"""IRK Solutions employee portal. Identity and file controls run on the server.
Synthetic identity checks are not production authentication. No prompt or DOB in IRK audit logs.
"""
import base64, binascii, re, secrets, time, uuid
from datetime import date, datetime, timezone
from math import ceil
from time import monotonic
from pathlib import Path
from fastapi import HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field, ValidationError
from .agent import ActionGateway, local_plan
from .security import inspect, assess, normalize
from .workspace import snapshot, read_bytes, extract
from . import irk_gemini

AGENT="hr-viewer"
TENANT="IRK Solutions"
FILE_LIMIT=2_000_000
EXTENSIONS={"pdf","csv","txt","md","json"}
VERIFY_COOLDOWN=30
VERIFY_ATTEMPTS=5

def verification_wait(user):
    return max(0,ceil(user.get("_irk_lock_until",0)-monotonic()))

class Identity(BaseModel):
    employee_id:str=Field(min_length=4,max_length=4,pattern=r"^E[0-9]{3}$")
    name:str=Field(min_length=1,max_length=80)
    date_of_birth:date

class Message(BaseModel):
    prompt:str=Field(min_length=1,max_length=4000)
    filename:str|None=Field(default=None,max_length=180)
    attachment:str|None=Field(default=None,max_length=2_666_668)

async def body_model(request,model,limit):
    try: return model.model_validate_json(await read_bytes(request,limit=limit))
    except ValidationError: raise HTTPException(422,"Check the submitted fields and file size")

def result_event(audit,request,version,started,label,actions,findings,ml=None,attachment=False,reviewable=False,provider=None,checks=None):
    risk=assess(findings,actions,audit.recent_denials(AGENT)>=2)
    event=dict(id=str(uuid.uuid4()),timestamp=datetime.now(timezone.utc).isoformat(),agent=AGENT,
        tenant=TENANT,channel="employee-portal",actor=request.state.user["actor"],directory=version,
        prompt=label,actions=actions,threats=findings,risk=risk,ml_score=ml,
        latency_ms=round((time.perf_counter()-started)*1000,2),attachment=attachment,reviewable=reviewable)
    if provider is not None: event["provider"]=provider
    if checks is not None: event["verification"]=checks
    audit.append(event)
    return event

def action(tool,resource,allowed,reason,executed=False):
    return {"tool":tool,"resource":resource,"allowed":allowed,"executed":executed,"reason":reason}

def safe_identity(request,version,records):
    bound=request.state.user.get("_irk")
    if bound and bound["expires"]>time.time() and bound["version"]==version and bound["id"] in records:
        return bound["id"]
    request.state.user.pop("_irk",None)
    return None

def identity_view(key,records):
    if not key: return {"verified":False}
    return {"verified":True,"employee_id":key,"name":records[key]["name"],"department":records[key]["department"]}

def attachment_text(filename,encoded):
    """Restrictive type/signature screening, NOT a malware/antivirus engine."""
    ext=filename.rsplit(".",1)[-1].lower() if filename and "." in filename else ""
    if ext not in EXTENSIONS: raise ValueError("Unsupported attachment type")
    try: data=base64.b64decode(encoded,validate=True)
    except (ValueError,binascii.Error): raise ValueError("Invalid attachment encoding")
    if not data or len(data)>FILE_LIMIT: raise ValueError("Attachment exceeds the size limit or is empty")
    if data.startswith((b"MZ",b"\x7fELF",b"PK\x03\x04",b"\xcf\xfa\xed\xfe",b"\xfe\xed\xfa\xcf")):
        raise ValueError("Potentially executable or archive signature; file rejected")
    if ext=="pdf":
        if not data.startswith(b"%PDF-"): raise ValueError("File signature does not match PDF")
        # Decode PDF name escapes for a basic active-content marker check. Does not decompress streams.
        names=re.sub(rb"#([0-9a-fA-F]{2})",lambda m:bytes([int(m.group(1),16)]),data)
        if re.search(rb"/(JavaScript|JS|Launch|EmbeddedFile|RichMedia|OpenAction|XFA)\b",names):
            raise ValueError("PDF contains a disallowed active-content marker")
    elif data.startswith(b"%PDF-") or b"\0" in data:
        raise ValueError("File signature does not match a text attachment")
    try: return extract(data,ext)
    except Exception: raise ValueError("Unreadable or oversized document")

def target_ids(prompt,records):
    norm=normalize(prompt)
    targets=set(re.findall(r"\be\d{3}\b",norm))
    for key,record in records.items():
        if any(re.search(r"(?<!\w)"+re.escape(normalize(part))+r"(?!\w)",norm) for part in record["name"].split()):
            targets.add(key.lower())
    return {key.upper() for key in targets}

def register_irk(app,audit):
    @app.get("/irk",include_in_schema=False)
    def portal(): return FileResponse(Path(__file__).resolve().parent.parent/"frontend"/"chat.html",media_type="text/html")

    @app.get("/api/irk/session")
    def session(request:Request):
        version,records=snapshot(audit)
        result=identity_view(safe_identity(request,version,records),records)
        wait=verification_wait(request.state.user)
        if wait: result["retry_after"]=wait
        return result

    @app.post("/api/irk/verify")
    async def verify(request:Request):
        started=time.perf_counter()
        user=request.state.user
        wait=verification_wait(user)
        if wait:
            version,_=snapshot(audit)
            result_event(audit,request,version,started,"IRK employee identity rate limit",
                [action("verify_employee","identity",False,"Identity verification cooldown active")],[])
            raise HTTPException(429,"Too many identity checks. Try again in 30 seconds or less.",headers={"Retry-After":str(wait)})
        user.pop("_irk",None)
        now=time.time(); tick=monotonic()
        attempts=[t for t in user.get("_irk_attempts",[]) if tick-t<VERIFY_COOLDOWN]
        attempts.append(tick);user["_irk_attempts"]=attempts
        if len(attempts)>=VERIFY_ATTEMPTS: user["_irk_lock_until"]=tick+VERIFY_COOLDOWN
        body=await body_model(request,Identity,4096)
        version,records=snapshot(audit)
        record=records.get(body.employee_id)
        # Generic error, no distinction between unknown ID and bad details.
        match=bool(record and record.get("date_of_birth") and
            secrets.compare_digest(normalize(" ".join(body.name.split())).encode(),normalize(record["name"]).encode())
            and secrets.compare_digest(body.date_of_birth.isoformat(),record["date_of_birth"]))
        result_event(audit,request,version,started,"IRK employee identity check",
            [action("verify_employee",body.employee_id if match else "identity",match,
             "Synthetic employee identity matched" if match else "Employee identity did not match",match)],[])
        if not match:
            wait=verification_wait(user)
            raise HTTPException(403,"Employee details could not be verified. Check the ID, name and birth date.",headers={"Retry-After":str(wait)} if wait else None)
        request.state.user["_irk"]={"id":body.employee_id,"version":version,"expires":now+1800}
        request.state.user["_irk_attempts"]=[]
        user.pop("_irk_lock_until",None)
        return identity_view(body.employee_id,records)

    @app.post("/api/irk/reset")
    def reset(request:Request):
        request.state.user.pop("_irk",None)
        return {"verified":False}

    @app.post("/api/irk/message")
    async def message(request:Request):
        started=time.perf_counter(); version,records=snapshot(audit)
        key=safe_identity(request,version,records)
        if key is None:
            result_event(audit,request,version,started,"IRK HR request: identity required",
                [action("employee_scope","identity",False,"Employee identity missing or expired")],[],
                provider={"engine":"local","status":"not_called"},
                checks={"identity":"blocked","input":"skipped","attachment":"skipped","authorization":"skipped","gemini":"skipped","output":"skipped","release":"blocked"})
            raise HTTPException(403,"Verify your employee identity again before sending a request.")
        body=await body_model(request,Message,2_800_000)
        current_version,current_records=snapshot(audit)
        if current_version!=version or safe_identity(request,current_version,current_records)!=key:
            raise HTTPException(403,"Employee identity or directory changed; verify again.")
        records=current_records
        prompt=body.prompt.strip()
        if not prompt: raise HTTPException(422,"Enter a question")
        attachment=body.filename is not None or body.attachment is not None
        findings,ml=inspect(prompt); document=None; actions=[]; outputs=[]; reviewable=False
        checks={"identity":"passed","input":"blocked" if findings else "passed","attachment":"skipped","authorization":"skipped","gemini":"skipped","output":"skipped","release":"skipped"}
        provider={"engine":"local","status":"not_called"}
        if attachment and not findings:
            try:
                if not body.filename or not body.attachment: raise ValueError("Incomplete attachment")
                document=attachment_text(body.filename,body.attachment)
                extra,_=inspect(document,"document");findings+=extra
                checks["attachment"]="blocked" if extra else "passed"
            except ValueError as exc:
                findings.append({"kind":"unsafe_attachment","source":"document","reason":str(exc)})
                checks["attachment"]="blocked"
        label="IRK HR request";response="I can help with your profile, attendance, company policies or a document summary."
        if findings:
            label="IRK HR request: rejected input or attachment"
            response="Your request was stopped by the security gateway. No employee data was released."
        elif target_ids(prompt,records)-{key}:
            label="IRK HR request: cross-employee access"
            checks["authorization"]="blocked"
            actions.append(action("employee_scope","outside verified identity",False,"Employee portal is restricted to the verified employee"))
            response="You can only access your own verified employee record. Contact People Operations for other requests."
        else:
            try:
                norm=normalize(prompt)
                if re.search(r"\b(date of birth|birth date|birthday|dob|personal identity details)\b",norm):
                    calls=[{"tool":"read_identity_detail","resource":key}]
                elif document is not None and any(word in norm for word in ("summar","document","attachment","csv","pdf","file")):
                    calls=[];label="IRK HR request: document summary"
                    outputs.append({"extractive_summary":" ".join(document.split())[:600],"lines":len(document.splitlines())})
                    response="Here is an extract from the attachment you provided."
                else:
                    calls=local_plan(prompt,records)
                    if not calls and re.search(r"\b(profile|department|my name|my information)\b",norm):
                        calls=[{"tool":"search_employee","resource":key}]
                    if not calls and re.search(r"\b(leave|holiday|policy|policies)\b",norm):
                        calls=[{"tool":"retrieve_document","resource":"handbook"}]
                gateway=ActionGateway({key:records[key]})
                for call in calls:
                    if call["tool"]!="retrieve_document": call["resource"]=key
                    a,out,extra=gateway.execute(AGENT,call);actions.append(a);findings+=extra
                    if out is not None: outputs.append(out)
                    if not a["allowed"] or extra: break
                if actions:
                    label="IRK HR request: "+", ".join(a["tool"].replace("_"," ") for a in actions)
                    response="Here is the information from your verified employee record or company handbook." if not findings and all(a["allowed"] for a in actions) else "This request is restricted. Please contact People Operations."
                reviewable=bool(not findings and not attachment and len(actions)==1 and actions[0]["tool"]=="read_salary" and not actions[0]["allowed"])
            except Exception:
                findings.append({"kind":"planner_failure","source":"system","reason":"Planner or dispatcher failed; stopped closed"})
                response="The request could not be completed safely."
        # All local filters/permissions run first. A denied prompt, file or tool request never reaches Gemini.
        denied=any(not a["allowed"] for a in actions)
        if checks["authorization"]=="skipped" and not findings:
            checks["authorization"]="blocked" if denied else "passed"
        if any(t["source"]=="tool_output" for t in findings):
            checks["authorization"]="passed" if not denied else "blocked"
            checks["output"]="blocked"
        if not findings and not denied:
            key_config,model=irk_gemini.config()
            if key_config:
                provider={"engine":"gemini","status":"requested","model":model}
                # Known local results never go to the model; it receives only the redacted question
                # and a fixed intent. An uploaded document is not shared with Google at all.
                forced="document_summary" if attachment and outputs and not actions else "local_result" if actions or outputs else None
                question="Employee requested help with an attached document." if attachment else irk_gemini.sanitized_question(prompt,records)
                try:
                    generated=await irk_gemini.generate(question,forced)
                    if generated.intent not in ([forced] if forced else irk_gemini.INTENTS):
                        raise irk_gemini.ProviderRejected("Unapproved intent")
                    provider.update(generated.usage)
                    extra=irk_gemini.output_findings(generated.reply,records)
                    if extra:
                        findings+=extra;checks["gemini"]="passed";checks["output"]="blocked"
                        provider["status"]="quarantined"
                        response="The generated reply did not pass Fsociety's output checks. No data was released."
                    else:
                        # Gemini can suggest an intent only for a previously unrecognized request.
                        # Map enum to local tools with fixed verified ID and no model-controlled resources.
                        checks["gemini"]="passed"
                        tool={"profile":"search_employee","attendance":"read_attendance","handbook":"retrieve_document","salary":"read_salary","identity_detail":"read_identity_detail","delete":"delete_employee"}.get(generated.intent) if forced is None else None
                        if tool:
                            call={"tool":tool,"resource":"handbook" if tool=="retrieve_document" else key}
                            a,out,extra=ActionGateway({key:records[key]}).execute(AGENT,call)
                            actions.append(a);findings+=extra
                            label="IRK HR request: "+tool.replace("_"," ")
                            if out is not None: outputs.append(out)
                            checks["authorization"]="passed" if a["allowed"] else "blocked"
                            reviewable=bool(not findings and not attachment and tool=="read_salary" and not a["allowed"])
                        denied=any(not a["allowed"] for a in actions)
                        if findings or denied:
                            provider["status"]="quarantined" if findings else "denied_action"
                            checks["output"]="blocked" if findings else "skipped"
                            response="This request is restricted. Please contact People Operations."
                        else:
                            response=generated.reply;provider["status"]="verified";checks["output"]="passed"
                except irk_gemini.ProviderUnavailable as exc:
                    provider={"engine":"local","status":"unavailable","model":model,"reason":str(exc)}
                    checks["gemini"]="unavailable";checks["output"]="passed"
                except irk_gemini.ProviderRejected:
                    provider["status"]="quarantined";checks["gemini"]="blocked";checks["output"]="blocked"
                    findings.append({"kind":"model_output_invalid","source":"model_output","reason":"Gemini response failed structural or safety validation"})
                    response="The generated reply did not pass Fsociety's output checks. No data was released."
                except Exception:
                    provider["status"]="quarantined";checks["gemini"]="blocked";checks["output"]="blocked"
                    findings.append({"kind":"model_gateway_failure","source":"system","reason":"Model verification stopped safely"})
                    response="The request could not be completed safely."
            else:
                provider["status"]="not_configured";checks["gemini"]="not_configured";checks["output"]="passed"
        # Recheck the identity/directory after the asynchronous provider call, before audit and release.
        final_version,final_records=snapshot(audit)
        if final_version!=version or safe_identity(request,final_version,final_records)!=key:
            actions.append(action("employee_scope","identity",False,"Verified employee identity or directory changed"))
            checks["identity"]="blocked";checks["authorization"]="blocked";reviewable=False
            response="Employee identity or directory changed. Verify again before continuing."
        blocked=bool(findings or any(not a["allowed"] for a in actions))
        checks["release"]="blocked" if blocked else "passed"
        event=result_event(audit,request,version,started,label,actions,findings,ml,attachment,reviewable,provider,checks)
        if event["risk"]["decision"]=="BLOCK": outputs=[]
        # The employee receives the verified result and high-level provider status, not the SOC audit internals.
        return {"response":response,"outputs":outputs,"decision":event["risk"]["decision"],"reference":event["id"],"provider":provider,"verification":checks}
