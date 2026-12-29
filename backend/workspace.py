import csv, io, json, re, uuid, time, threading
from datetime import date, datetime, timezone
from fastapi import Request, HTTPException
from pydantic import BaseModel, Field
from .access import admin
from .agent import EMPLOYEES, ActionGateway
from .security import inspect, assess
from .audit import redact

pdf_lock=threading.Lock()
async def read_bytes(request,limit=2_000_000):
    data=bytearray()
    async for chunk in request.stream():
        data.extend(chunk)
        if len(data)>limit: raise HTTPException(413,"Request exceeds the size limit")
    return bytes(data)

def extract(data,ext):
    if ext in ("txt","csv","md","json"):
        text=data.decode("utf-8-sig")
    elif ext=="pdf":
        import pypdfium2 as pdf
        with pdf_lock, pdf.PdfDocument(data) as doc:
            if len(doc)>15: raise ValueError()
            text="\n".join(page.get_textpage().get_text_range() for page in doc)
    else: raise ValueError()
    if not text.strip() or len(text)>8000 or "\0" in text: raise ValueError()
    return text

def parse_records(data):
    rows=csv.DictReader(io.StringIO(data.decode("utf-8-sig"),newline=""))
    required=["id","name","department","attendance","salary"]
    if rows.fieldnames not in (required, required+["date_of_birth"]): raise ValueError()
    has_dob="date_of_birth" in rows.fieldnames
    records={}
    for row in rows:
        key=row.pop("id")
        if len(row)!=(5 if has_dob else 4) or not re.fullmatch("E[0-9]{3}",key) or key in records: raise ValueError()
        for field in ("name","department"):
            value=row[field].strip()
            if not 1<=len(value)<=80 or inspect(value,"document")[0]: raise ValueError()
            row[field]=value
        for field,limit in (("attendance",31),("salary",10**9)):
            row[field]=int(row[field])
            if not 0<=row[field]<=limit: raise ValueError()
        if has_dob:
            value=row["date_of_birth"]
            if date.fromisoformat(value).isoformat()!=value or not date(1900,1,1)<=date.fromisoformat(value)<=date.today(): raise ValueError()
        records[key]=row
    if not records: raise ValueError()
    return records

class Approval(BaseModel):
    reason:str=Field(min_length=10,max_length=300)

def directory_snapshot(row):
    if not row: return "sample-irk-v1",EMPLOYEES
    version,records=row[0],json.loads(row[1])
    # Upgrade the previous built-in sample, never an imported directory.
    if version.startswith("sample") and any("date_of_birth" not in r for r in records.values()):
        return "sample-irk-v1",EMPLOYEES
    return version,records

def snapshot(audit):
    with audit.connect() as db:
        row=db.execute("SELECT version,records FROM directory WHERE slot=1").fetchone()
    return directory_snapshot(row)

def register(app,audit):
    with audit.connect() as db:
        db.execute("CREATE TABLE IF NOT EXISTS directory(slot INTEGER PRIMARY KEY,version TEXT,records TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS reviews(original TEXT PRIMARY KEY,created REAL)")
    @app.post("/api/extract")
    async def document(request:Request,ext:str):
        data=await read_bytes(request)
        try: return {"text":extract(data,ext.lower())}
        except Exception: raise HTTPException(422,"Use a readable text PDF (up to 15 pages), CSV, JSON, Markdown or TXT within 8,000 characters")
    @app.get("/api/directory")
    def directory():
        version,records=snapshot(audit)
        return {"source":"Sample" if version.startswith("sample") else "Imported","count":len(records),"version":version}
    @app.post("/api/directory")
    async def upload(request:Request,reset:bool=False):
        admin(request)
        data=await read_bytes(request)
        try: records=EMPLOYEES if reset else parse_records(data)
        except Exception: raise HTTPException(422,"Invalid CSV. Use unique E001-style IDs, name, department, attendance (0–31) and nonnegative integer salary; optional final date_of_birth column (YYYY-MM-DD).")
        with audit.connect() as db:
            db.execute("INSERT OR REPLACE INTO directory VALUES (1,?,?)",(("sample-" if reset else "")+str(uuid.uuid4()),json.dumps(records)))
        return {"count":len(records),"source":"Sample" if reset else "Imported"}
    @app.post("/api/review/{original}")
    def review(original:str,request:Request,body:Approval):
        started=time.perf_counter()
        admin(request)
        if len(body.reason.strip())<10: raise HTTPException(422,"Provide a meaningful justification")
        with audit.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row=db.execute("SELECT data FROM events WHERE id=?",(original,)).fetchone()
            if not row: raise HTTPException(404,"Event not found")
            e=json.loads(row[0])
            age=time.time()-datetime.fromisoformat(e["timestamp"]).timestamp()
            current=db.execute("SELECT version,records FROM directory WHERE slot=1").fetchone()
            version,records=directory_snapshot(current)
            actions=e["actions"]
            if not (0<=age<=600 and e.get("directory")==version and e.get("reviewable") and
                    e["agent"]=="hr-viewer" and e["risk"]["decision"]=="BLOCK" and not e["threats"]
                    and len(actions)==1 and actions[0]["tool"]=="read_salary" and not actions[0]["allowed"]
                    and not actions[0]["executed"] and actions[0]["resource"] in records):
                raise HTTPException(403,"This decision cannot be overridden")
            db.execute("DELETE FROM reviews WHERE created<?",(time.time()-86400,))
            if not db.execute("INSERT OR IGNORE INTO reviews VALUES (?,?)",(original,time.time())).rowcount:
                raise HTTPException(409,"Already reviewed")
            action,output,findings=ActionGateway(records).execute("hr-admin",actions[0])
            event=dict(id=str(uuid.uuid4()),timestamp=datetime.now(timezone.utc).isoformat(),agent="hr-admin",
                actor=request.state.user["actor"],prompt="Administrator review of "+original,original=original,
                justification=redact(body.reason),directory=version,actions=[action],threats=findings,
                risk=assess(findings,[action]),ml_score=None,latency_ms=round((time.perf_counter()-started)*1000,2))
            if e.get("tenant"):
                event.update(tenant=e["tenant"],channel="administrator-review")
            db.execute("INSERT INTO events VALUES (?,?,?,?)",(event["id"],event["timestamp"],event["agent"],json.dumps(event)))
        return {"event":event,"output":output if event["risk"]["decision"]=="ALLOW" else None}
