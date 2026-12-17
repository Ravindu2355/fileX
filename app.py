import os, re, hmac, hashlib, base64, json, socket, ipaddress, mimetypes
from urllib.parse import urlparse, quote
from datetime import datetime, timezone
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, StreamingResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
import httpx

APP_SECRET=os.getenv("APP_SECRET","xxxxx").strip()
ADMIN_KEY=os.getenv("ADMIN_KEY","xxxxx").strip()
MAX_URL_LENGTH=8192
TIMEOUT=float(os.getenv("UPSTREAM_TIMEOUT","60"))
app=FastAPI(title="StreamLink", docs_url=None, redoc_url=None)

def check_url(url):
    if not isinstance(url,str) or len(url)>MAX_URL_LENGTH:
        raise HTTPException(400,"Invalid URL.")
    p=urlparse(url)
    if p.scheme not in ("http","https") or not p.hostname or p.username or p.password:
        raise HTTPException(400,"Use a valid public HTTP or HTTPS URL.")
    host=p.hostname.lower().rstrip(".")
    if host in ("localhost",) or host.endswith((".localhost",".local")):
        raise HTTPException(400,"Local addresses are not allowed.")
    try:
        infos=socket.getaddrinfo(host, p.port or (443 if p.scheme=="https" else 80), type=socket.SOCK_STREAM)
        ips={x[4][0].split("%")[0] for x in infos}
        if not ips:
            raise ValueError()
        for ip in ips:
            addr=ipaddress.ip_address(ip)
            if not addr.is_global:
                raise HTTPException(400,"Private or reserved network addresses are not allowed.")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(400,"Could not validate the host name.")
    return p

def sign(payload):
    raw=json.dumps(payload,separators=(",",":"),sort_keys=True).encode()
    enc=base64.urlsafe_b64encode(raw).decode().rstrip("=")
    sig=hmac.new(APP_SECRET.encode(),enc.encode(),hashlib.sha256).hexdigest()
    return enc+"."+sig

def unsign(token):
    try:
        enc,sig=token.split(".",1)
        expected=hmac.new(APP_SECRET.encode(),enc.encode(),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig,expected): raise ValueError()
        raw=base64.urlsafe_b64decode(enc+"="*((4-len(enc)%4)%4))
        data=json.loads(raw)
        if data.get("exp",0)<datetime.now(timezone.utc).timestamp(): raise ValueError()
        check_url(data["url"])
        return data
    except HTTPException: raise
    except Exception:
        raise HTTPException(403,"This link is invalid or expired.")

def safe_filename(name):
    name=(name or "download").replace("\\","/").split("/")[-1]
    name=re.sub(r'[\x00-\x1f\x7f"<>:|?*]',"_",name).strip(" .")
    return (name or "download")[:180]

@app.get("/",response_class=HTMLResponse)
async def home():
    with open("static/index.html",encoding="utf-8") as f: return f.read()

@app.post("/api/create")
async def create(request: Request):
    if not APP_SECRET or not ADMIN_KEY:
        raise HTTPException(503,"Set APP_SECRET and ADMIN_KEY environment variables before using this service.")
    if request.headers.get("x-admin-key","") != ADMIN_KEY:
        raise HTTPException(401,"Incorrect admin key.")
    body=await request.json()
    url=body.get("url","")
    check_url(url)
    name=safe_filename(body.get("filename") or urlparse(url).path.rsplit("/",1)[-1] or "video.mp4")
    headers={}
    ua=str(body.get("user_agent","")).strip()
    ref=str(body.get("referer","")).strip()
    if ua: headers["User-Agent"]=ua[:500]
    if ref:
        rp=urlparse(ref)
        if rp.scheme not in ("http","https") or not rp.netloc: raise HTTPException(400,"Invalid Referer.")
        headers["Referer"]=ref[:2000]
    # Keep headers deliberately limited; do not accept Cookie/Authorization from a public UI.
    token=sign({"url":url,"filename":name,"headers":headers,
                "exp":datetime.now(timezone.utc).timestamp()+86400})
    return {"url":str(request.base_url).rstrip("/")+"/f/"+token,"filename":name,"expires_in":"24 hours",
            "note":"This is a streaming link; the server relays the source and does not store the full file."}

@app.api_route("/f/{token}",methods=["GET","HEAD"])
async def relay(token: str, request: Request):
    data=unsign(token)
    url=data["url"]
    check_url(url)
    headers=dict(data.get("headers",{}))
    rng=request.headers.get("range")
    if rng: headers["Range"]=rng
    headers["Accept-Encoding"]="identity"
    client=httpx.AsyncClient(follow_redirects=False,timeout=httpx.Timeout(TIMEOUT,connect=20))
    try:
        upstream=await client.send(client.build_request(request.method,url,headers=headers),stream=True)
        if upstream.status_code in (301,302,303,307,308):
            await upstream.aclose(); await client.aclose()
            raise HTTPException(502,"Source returned a redirect. Use its final media URL.")
        if upstream.status_code not in (200,206,304,416):
            status=upstream.status_code
            await upstream.aclose(); await client.aclose()
            raise HTTPException(502,f"Source server returned HTTP {status}.")
        out={}
        for key in ("content-type","content-length","content-range","accept-ranges","last-modified","etag"):
            if key in upstream.headers: out[key]=upstream.headers[key]
        out["Content-Disposition"]="inline; filename*=UTF-8''"+quote(data["filename"])
        out["Cache-Control"]="no-store"
        if request.method=="HEAD" or upstream.status_code in (304,416):
            status=upstream.status_code
            await upstream.aclose(); await client.aclose()
            return StreamingResponse(iter(()),status_code=status,headers=out)
        async def stream():
            try:
                async for chunk in upstream.aiter_bytes(): yield chunk
            finally:
                await upstream.aclose()
                await client.aclose()
        return StreamingResponse(stream(),status_code=upstream.status_code,headers=out)
    except HTTPException: raise
    except Exception as e:
        await client.aclose()
        raise HTTPException(502,"Could not reach the source server. Check the URL and required headers.")

@app.get("/health")
async def health(): return {"ok":True,"service":"StreamLink"}
