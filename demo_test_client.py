import os,secrets
from unittest.mock import patch
from fastapi.testclient import TestClient

def signed_client(app,role="admin"):
    c=TestClient(app,headers={"X-Fsociety":"1"},base_url=os.getenv("APP_ORIGIN","http://127.0.0.1:8001"))
    code=secrets.token_urlsafe(20)
    with patch.dict(os.environ,{"FS_"+role.upper()+"_CODE":code}):
        assert c.post("/auth/login",json={"role":role,"code":code}).status_code==200
    return c