"""Single-worker workspace authentication. OAuth tokens never reach the browser."""
import os, time, secrets
from urllib.parse import urlsplit
from fastapi import Request, HTTPException
from fastapi.responses import RedirectResponse, JSONResponse
from authlib.integrations.httpx_client import AsyncOAuth2Client
from pydantic import BaseModel, Field

class Login(BaseModel):
    role: str
    code: str = Field(min_length=12,max_length=256)

def google_picture(value):
    if not isinstance(value, str) or len(value)>2048:
        return None
    try:
        url=urlsplit(value)
        host=url.hostname or ""
        if url.scheme=="https" and (host=="googleusercontent.com" or host.endswith(".googleusercontent.com")) and not url.username and not url.password and url.port in (None,443):
            return value
    except ValueError:
        pass
    return None

def install(app):
    sessions, flows, attempts = {}, {}, {}
    origin=os.getenv("APP_ORIGIN","http://127.0.0.1:8001").rstrip("/")
    secure=origin.startswith("https://")
    callback=origin+"/auth/callback"
    cid=os.getenv("GOOGLE_CLIENT_ID")
    secret=os.getenv("GOOGLE_CLIENT_SECRET")
    enabled=bool(cid and secret)
    def cookie(response,key,value,ttl):
        response.set_cookie(key,value,max_age=ttl,httponly=True,samesite="lax",secure=secure,path="/")
        return response
    def login(request,user,response):
        previous=sessions.pop(request.cookies.get("fs_session"),None)
        if previous: previous[1].pop("_irk",None)
        token=secrets.token_urlsafe(32)
        sessions[token]=(time.time()+28800,user)
        return cookie(response,"fs_session",token,28800)
    @app.middleware("http")
    async def protect(request:Request,call_next):
        now=time.time()
        for store in (sessions,flows,attempts):
            for key,(expires,_) in list(store.items()):
                if expires<=now: store.pop(key,None)
        path=request.url.path
        if request.method not in ("GET","HEAD"):
            if request.headers.get("x-fsociety")!="1" or request.headers.get("origin",origin)!=origin:
                return JSONResponse({"detail":"Check APP_ORIGIN and request header"},403)
        ident=sessions.get(request.cookies.get("fs_session"))
        public=path in ("/login.html","/portal.css","/login.js","/auth/config","/auth/login","/auth/google","/auth/callback","/api/health")
        if not public and not ident:
            return JSONResponse({"detail":"Sign in required"},401) if path.startswith("/api/") else RedirectResponse("/login.html",303)
        if ident: request.state.user=ident[1]
        response=await call_next(request)
        response.headers["Cache-Control"]="no-store"
        response.headers["X-Content-Type-Options"]="nosniff"
        response.headers["X-Frame-Options"]="DENY"
        response.headers["Referrer-Policy"]="no-referrer"
        return response
    @app.get("/auth/config")
    def config(): return {"google":enabled}
    @app.post("/auth/login")
    async def local(request:Request,body:Login):
        ip=request.client.host
        expiry,n=attempts.get(ip,(time.time()+60,0))
        if n>=8: raise HTTPException(429,"Wait one minute before trying again")
        attempts[ip]=(expiry,n+1)
        key={"admin":"FS_ADMIN_CODE","analyst":"FS_ANALYST_CODE"}.get(body.role)
        code=os.getenv(key,"") if key else ""
        if len(code)<12 or not secrets.compare_digest(code.encode(),body.code.encode()):
            raise HTTPException(401,"Invalid or unconfigured access code")
        return login(request,{"role":body.role,"actor":"local-"+body.role,"name":"Administrator" if body.role=="admin" else "SOC analyst","email":None,"picture":None,"provider":"local"},JSONResponse({"ok":True}))
    @app.post("/api/logout")
    async def logout(request:Request):
        previous=sessions.pop(request.cookies.get("fs_session"),None)
        if previous: previous[1].pop("_irk",None)
        return cookie(JSONResponse({"ok":True}),"fs_session","",0)
    @app.get("/api/me")
    def me(request:Request): return {key:request.state.user.get(key) for key in ("role","actor","name","email","picture","provider")}
    def client():
        return AsyncOAuth2Client(cid,secret,redirect_uri=callback,scope="openid email profile",code_challenge_method="S256",token_endpoint_auth_method="client_secret_post")
    @app.get("/auth/google")
    async def google():
        if not enabled: raise HTTPException(503,"Google OAuth is not configured")
        verifier=secrets.token_urlsafe(48)
        async with client() as oauth:
            url,state=oauth.create_authorization_url("https://accounts.google.com/o/oauth2/v2/auth",code_verifier=verifier)
        key=secrets.token_urlsafe(32)
        flows[key]=(time.time()+300,(state,verifier))
        return cookie(RedirectResponse(url,303),"fs_flow",key,300)
    @app.get("/auth/callback")
    async def callback_route(request:Request,state:str="",code:str=""):
        flow=flows.pop(request.cookies.get("fs_flow"),None)
        if not enabled or not flow or not code or flow[1][0]!=state:
            raise HTTPException(403,"Invalid or expired OAuth flow")
        try:
            async with client() as oauth:
                await oauth.fetch_token("https://oauth2.googleapis.com/token",code=code,code_verifier=flow[1][1],grant_type="authorization_code")
                profile=(await oauth.get("https://openidconnect.googleapis.com/v1/userinfo")).raise_for_status().json()
        except Exception:
            raise HTTPException(502,"Google sign-in failed")
        email=profile.get("email","")
        subject=profile.get("sub")
        if not isinstance(email,str) or not isinstance(subject,str) or not subject:
            raise HTTPException(403,"Invalid account profile")
        email=email.strip().lower()
        for role in ("admin","analyst"):
            allowed=os.getenv("FS_"+role.upper()+"_EMAILS","").lower().split(",")
            if email and profile.get("email_verified") is True and email in [x.strip() for x in allowed]:
                name=profile.get("name")
                name=(name.strip()[:160] if isinstance(name,str) else "") or email
                return login(request,{"role":role,"actor":"google-"+subject,"name":name,"email":email,"picture":google_picture(profile.get("picture")),"provider":"google"},RedirectResponse("/",303))
        raise HTTPException(403,"Account has not been invited")

def admin(request):
    if request.state.user["role"]!="admin": raise HTTPException(403,"Administrator required")
