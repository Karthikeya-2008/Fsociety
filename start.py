"""Local-only demo launcher. Credentials are ephemeral unless supplied by the operator."""
import os,secrets
from pathlib import Path
import uvicorn
def load_irk_config():
    # Only the IRK fields are loaded; existing OAuth/session environment is untouched.
    path=Path(__file__).resolve().parent/".env.irk"
    if path.is_file():
        for line in path.read_text(encoding="utf-8-sig").splitlines():
            field,sep,value=line.partition("=")
            if sep and field.strip() in {"IRK_GEMINI_API_KEY","IRK_GEMINI_MODEL"}:
                os.environ.setdefault(field.strip(),value.strip())

if __name__=="__main__":
    load_irk_config()
    port=int(os.getenv("FS_PORT","8010"))
    os.environ["APP_ORIGIN"]=f"http://127.0.0.1:{port}"
    for role in ("ADMIN","ANALYST"):
        key=f"FS_{role}_CODE"
        if not os.getenv(key):
            os.environ[key]=secrets.token_urlsafe(16)
            print(role,"access code:",os.environ[key],flush=True)
    print("Open",os.environ["APP_ORIGIN"],flush=True)
    uvicorn.run("backend.main:app",host="127.0.0.1",port=port,access_log=False)