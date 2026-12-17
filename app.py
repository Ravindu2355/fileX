import os, re, uuid, hmac, hashlib, threading, time, socket, ipaddress
from pathlib import Path
from urllib.parse import urlparse, urljoin, unquote
import requests
from fastapi import FastAPI, HTTPException, Header, Request
from fastapi.responses import HTMLResponse, StreamingResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

APP_DIR = Path(__file__).resolve().parent
DOWNLOAD_DIR = Path(os.getenv("DOWNLOAD_DIR", str(APP_DIR / "downloads"))).resolve()
DOWNLOAD_DIR.mkdir(parents=True, exist_ok=True)
ADMIN_KEY = os.getenv("ADMIN_KEY", "change-this-admin-key")
SIGNING_KEY = os.getenv("SIGNING_KEY", ADMIN_KEY).encode()
MAX_BYTES = int(os.getenv("MAX_DOWNLOAD_BYTES", str(5 * 1024**3)))
CHUNK = 1024 * 1024

app = FastAPI(title="StreamLink Downloader")
app.mount("/static", StaticFiles(directory=str(APP_DIR / "static")), name="static")
jobs = {}
jobs_lock = threading.Lock()

def safe_name(name):
    name = unquote(str(name or "download.bin")).replace("\\", "/").split("/")[-1]
    name = re.sub(r'[^A-Za-z0-9._ ()\-\[\]]+', "_", name).strip(" .")
    return (name[:160] or "download.bin")

def admin_ok(key):
    return bool(key) and hmac.compare_digest(str(key), ADMIN_KEY)

def check_public_url(url):
    p = urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("Only valid HTTP/HTTPS URLs are supported.")
    host = p.hostname.lower()
    if host in ("localhost",) or host.endswith(".local"):
        raise ValueError("Local/private hosts are not allowed.")
    try:
        infos = socket.getaddrinfo(host, p.port or (443 if p.scheme == "https" else 80))
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if not ip.is_global:
                raise ValueError("Private or non-public network addresses are blocked.")
    except socket.gaierror:
        raise ValueError("Could not resolve the source hostname.")
    return url

def fetch_response(url, headers):
    current = url
    for _ in range(6):
        check_public_url(current)
        r = requests.get(current, headers=headers, stream=True, timeout=(20, 60), allow_redirects=False)
        if r.is_redirect or r.is_permanent_redirect:
            loc = r.headers.get("Location")
            r.close()
            if not loc: raise RuntimeError("Source returned an invalid redirect.")
            current = urljoin(current, loc)
            continue
        r.raise_for_status()
        return r
    raise RuntimeError("Too many redirects from source.")

def worker(job_id, url, filename, ua, referer):
    job = jobs[job_id]
    temp = DOWNLOAD_DIR / (job_id + ".part")
    final = DOWNLOAD_DIR / (job_id + "_" + filename)
    headers = {"User-Agent": ua or "Mozilla/5.0 StreamLinkDownloader/1.0"}
    if referer: headers["Referer"] = referer
    try:
        job.update(status="connecting", message="Connecting to source…")
        with fetch_response(url, headers) as r:
            total = int(r.headers.get("Content-Length") or 0)
            if total and total > MAX_BYTES:
                raise RuntimeError(f"File exceeds configured limit ({MAX_BYTES} bytes).")
            job.update(status="downloading", total=total, content_type=r.headers.get("Content-Type", "application/octet-stream"))
            got = 0
            with open(temp, "wb") as f:
                for chunk in r.iter_content(chunk_size=CHUNK):
                    if job.get("cancel"):
                        raise InterruptedError("Download cancelled by admin.")
                    if not chunk: continue
                    got += len(chunk)
                    if got > MAX_BYTES:
                        raise RuntimeError(f"Download exceeded configured limit ({MAX_BYTES} bytes).")
                    f.write(chunk)
                    job["downloaded"] = got
                    job["updated"] = time.time()
                f.flush()
                os.fsync(f.fileno())
        os.replace(temp, final)
        job.update(status="completed", path=str(final), filename=filename, downloaded=got, total=total or got, message="Download completed.")
    except InterruptedError as e:
        temp.unlink(missing_ok=True)
        job.update(status="cancelled", message=str(e))
    except Exception as e:
        temp.unlink(missing_ok=True)
        job.update(status="error", message=str(e)[:500])
    finally:
        job["updated"] = time.time()

def token_for(job_id):
    return hmac.new(SIGNING_KEY, job_id.encode(), hashlib.sha256).hexdigest()

def valid_token(job_id, token):
    return hmac.compare_digest(token_for(job_id), token or "")

@app.get("/", response_class=HTMLResponse)
def home():
    return (APP_DIR / "static" / "index.html").read_text(encoding="utf-8")

@app.get("/api/health")
def health():
    return {"ok": True, "download_dir": str(DOWNLOAD_DIR), "max_bytes": MAX_BYTES}

@app.post("/api/download")
def create_download(data: dict, x_admin_key: str = Header(default="")):
    if not admin_ok(x_admin_key): raise HTTPException(401, "Invalid admin key.")
    url = str(data.get("url", "")).strip()
    if len(url) > 8000: raise HTTPException(400, "Source URL is too long.")
    try: check_public_url(url)
    except Exception as e: raise HTTPException(400, str(e))
    filename = safe_name(data.get("filename") or urlparse(url).path.split("/")[-1] or "download.bin")
    ua = str(data.get("user_agent", ""))[:1000]
    referer = str(data.get("referer", ""))[:2000]
    if referer:
        try:
            if urlparse(referer).scheme not in ("http", "https"): raise ValueError()
        except Exception: raise HTTPException(400, "Referer must be an HTTP/HTTPS URL.")
    job_id = uuid.uuid4().hex
    with jobs_lock:
        jobs[job_id] = {"id":job_id, "status":"queued", "filename":filename, "downloaded":0, "total":0,
                        "message":"Queued", "created":time.time(), "updated":time.time(), "cancel":False}
    threading.Thread(target=worker, args=(job_id,url,filename,ua,referer), daemon=True).start()
    return {"id":job_id, "status_url":f"/api/status/{job_id}", "download_url":f"/file/{job_id}?token={token_for(job_id)}"}

@app.get("/api/status/{job_id}")
def status(job_id: str, x_admin_key: str = Header(default="")):
    if not admin_ok(x_admin_key): raise HTTPException(401, "Invalid admin key.")
    j = jobs.get(job_id)
    if not j: raise HTTPException(404, "Job not found (server may have restarted).")
    total, done = j.get("total",0), j.get("downloaded",0)
    return {k:v for k,v in j.items() if k not in ("cancel","path")} | {
        "progress": round(done*100/total,1) if total else 0,
        "download_url": f"/file/{job_id}?token={token_for(job_id)}" if j.get("status")=="completed" else None
    }

@app.post("/api/cancel/{job_id}")
def cancel(job_id: str, x_admin_key: str = Header(default="")):
    if not admin_ok(x_admin_key): raise HTTPException(401, "Invalid admin key.")
    j = jobs.get(job_id)
    if not j: raise HTTPException(404, "Job not found.")
    if j.get("status") in ("completed","error","cancelled"): raise HTTPException(409, "Job is already finished.")
    j["cancel"] = True
    return {"ok":True}

@app.get("/api/files")
def list_files(x_admin_key: str = Header(default="")):
    if not admin_ok(x_admin_key): raise HTTPException(401, "Invalid admin key.")
    out=[]
    for p in DOWNLOAD_DIR.iterdir():
        if p.is_file() and not p.name.endswith(".part"):
            out.append({"name":p.name,"size":p.stat().st_size,"modified":p.stat().st_mtime})
    return {"files":sorted(out,key=lambda x:x["modified"],reverse=True), "total":sum(x["size"] for x in out)}

@app.post("/api/clean")
def clean(data: dict, x_admin_key: str = Header(default="")):
    if not admin_ok(x_admin_key): raise HTTPException(401, "Invalid admin key.")
    confirm = str(data.get("confirm",""))
    if confirm != "DELETE ALL": raise HTTPException(400, 'Confirmation text must be "DELETE ALL".')
    removed=0; errors=[]
    for p in DOWNLOAD_DIR.iterdir():
        if p.is_file():
            try: p.unlink(); removed+=1
            except Exception as e: errors.append(f"{p.name}: {e}")
    with jobs_lock:
        for j in jobs.values():
            if j.get("status") not in ("completed","error","cancelled"):
                j["cancel"]=True
    return {"removed":removed,"errors":errors}

@app.get("/file/{job_id}")
def serve_file(job_id: str, request: Request, token: str = ""):
    if not valid_token(job_id, token): raise HTTPException(403, "Invalid or expired link.")
    j=jobs.get(job_id)
    if not j or j.get("status")!="completed": raise HTTPException(404, "File is not available.")
    path=Path(j["path"])
    if not path.exists(): raise HTTPException(404, "File no longer exists on this instance.")
    size=path.stat().st_size
    range_header=request.headers.get("range")
    start,end=0,size-1
    status_code=200
    headers={"Accept-Ranges":"bytes","Content-Disposition":f'attachment; filename="{safe_name(j["filename"])}"',
             "Content-Type":j.get("content_type","application/octet-stream")}
    if range_header:
        m=re.match(r"bytes=(\d*)-(\d*)$",range_header.strip())
        if not m: raise HTTPException(416,"Invalid range.")
        if m.group(1): start=int(m.group(1))
        if m.group(2): end=int(m.group(2))
        if not m.group(1) and m.group(2):
            length=int(m.group(2)); start=max(0,size-length)
        end=min(end,size-1)
        if start>=size or start>end: return JSONResponse({"detail":"Range not satisfiable"},status_code=416,headers={"Content-Range":f"bytes */{size}"})
        status_code=206
        headers["Content-Range"]=f"bytes {start}-{end}/{size}"
    length=end-start+1
    headers["Content-Length"]=str(length)
    def body():
        with open(path,"rb") as f:
            f.seek(start); remaining=length
            while remaining:
                b=f.read(min(CHUNK,remaining))
                if not b: break
                remaining-=len(b); yield b
    return StreamingResponse(body(),status_code=status_code,headers=headers,media_type=headers["Content-Type"])
