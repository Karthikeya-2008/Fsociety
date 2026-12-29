"""Local-only demo launcher. Credentials are ephemeral unless supplied by the operator."""
import os,secrets
import uvicorn
if __name__=="__main__":
    port=int(os.getenv("FS_PORT","8010"))
    os.environ["APP_ORIGIN"]=f"http://127.0.0.1:{port}"
    for role in ("ADMIN","ANALYST"):
        key=f"FS_{role}_CODE"
        if not os.getenv(key):
            os.environ[key]=secrets.token_urlsafe(16)
            print(role,"access code:",os.environ[key],flush=True)
    print("Open",os.environ["APP_ORIGIN"],flush=True)
    uvicorn.run("backend.main:app",host="127.0.0.1",port=port,access_log=False)