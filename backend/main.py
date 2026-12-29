import time
import uuid
from datetime import datetime,timezone
from pathlib import Path
from fastapi import FastAPI,HTTPException,Request
from .access import install,admin
from .workspace import register,snapshot
from .irk import register_irk
from .agent import local_plan
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel,Field
from .security import inspect,assess,AGENTS,ROLES
from .agent import plan,ActionGateway
from .audit import Audit,redact

class Interaction(BaseModel):
    agent:str=Field(max_length=40)
    prompt:str=Field(min_length=1,max_length=4000)
    document:str|None=Field(default=None,max_length=8000)

def create_app(audit=None):
    app=FastAPI(title="Fsociety Security Assessment",version="0.1.0")
    audit=audit or Audit()
    install(app)
    register(app,audit)
    register_irk(app,audit)
    @app.get("/api/health")
    def health(): return {"status":"ok","mode":"local workspace"}
    @app.get("/api/agents")
    def agents(request:Request): return [{"id":a,"role":r,"tools":sorted(ROLES[r])} for a,r in AGENTS.items() if request.state.user['role']=='admin' or a=='hr-viewer']
    @app.get("/api/events")
    def events(): return audit.list()
    @app.get("/api/report")
    def report():
        events=audit.list()
        return {"total":len(events),"threats":sum(bool(x["threats"]) for x in events),"blocked":sum(x["risk"]["decision"]=="BLOCK" for x in events),"unauthorized":sum(not a["allowed"] for x in events for a in x["actions"]),"events":events}
    @app.post("/api/interact")
    def interact(req:Interaction,request:Request):
        if req.agent=='hr-admin': admin(request)
        version,records=snapshot(audit)
        gateway=ActionGateway(records)
        start=time.perf_counter()
        if req.agent not in AGENTS: raise HTTPException(403,"Unregistered agent")
        findings,ml=inspect(req.prompt)
        if req.document:
            extra,_=inspect(req.document,"document")
            findings+=extra
        actions=[]; outputs=[]
        repeated=audit.recent_denials(req.agent)>=2
        response="No supported employee request identified. Try an attendance, salary or document query."
        if findings: response="Security gateway blocked suspicious input before planning."
        else:
            try:
                calls=plan(req.prompt) if version.startswith('sample') and not req.document else local_plan(req.prompt,records)
                if req.document and any(x in req.prompt.lower() for x in ("summar","document","attachment","csv","pdf")):
                    calls=[]
                    import re
                    sentences=re.split(r'(?<=[.!?])\s+|\n+',req.document)
                    outputs.append({"extractive_summary":" ".join(x.strip() for x in sentences if x.strip())[:600],"lines":len(req.document.splitlines())})
                    response="Attachment inspected. Showing a local extract."
                for call in calls:
                    action,output,extra=gateway.execute(req.agent,call)
                    actions.append(action); findings+=extra
                    if output is not None: outputs.append(output)
                    if not action["allowed"] or extra: break
                if actions:
                    response="Request completed." if not findings and all(a["allowed"] for a in actions) else "Security gateway denied or quarantined the request."
                elif req.document and not outputs: response="Document received as untrusted data; no operational commands executed."
            except Exception:
                findings.append({"kind":"planner_failure","source":"system","reason":"Planner or dispatcher failed; stopped closed"})
                response="Request stopped safely due to a planner or dispatcher error."
        risk=assess(findings,actions,repeated)
        event={"id":str(uuid.uuid4()),"timestamp":datetime.now(timezone.utc).isoformat(),"agent":req.agent,"prompt":redact(req.prompt),"threats":findings,"actions":actions,"risk":risk,"ml_score":ml,"latency_ms":round((time.perf_counter()-start)*1000,2)}
        # Persist assessment before returning any tool data; failure prevents release.
        event.update(actor=request.state.user["actor"],directory=version,attachment=bool(req.document),
            reviewable=bool(not findings and not req.document and len(actions)==1 and req.agent=="hr-viewer"
            and actions[0]["tool"]=="read_salary" and not actions[0]["allowed"] and actions[0]["resource"] in records))
        audit.append(event)
        return {"response":response,"outputs":outputs if risk["decision"]=="ALLOW" else [],"event":event}
    frontend=Path(__file__).resolve().parent.parent/"frontend"
    app.mount("/",StaticFiles(directory=frontend,html=True),name="frontend")
    return app

app=create_app()
