import os, time, uuid, hmac, threading, shutil, stat, json
from pathlib import Path
from collections import Counter
from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException, Depends, Header
from pydantic import BaseModel, Field, ConfigDict
from common import read,write,now,jobid,commitid,sha
from fetch import fetch
from review import review
STATE=Path(os.getenv('STATE','/state')); SNAP=Path(os.getenv('SNAPSHOTS','/snapshots')); RESULTS=Path(os.getenv('SCAN_RESULTS','/scan-results')); CONFIG=Path(os.getenv('REPO_CONFIG','/config/repositories.json')); LOCK=threading.Lock(); STOP=threading.Event()
os.umask(0o022)
ACTIVE={'queued','fetching','scanning','reviewing'}

def safe_read(p):
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_size>64*1024*1024: raise ValueError('invalid result file')
        return json.load(f)
def auth(authorization:str=Header(default='')):
    if not hmac.compare_digest(authorization.encode(),('Bearer '+os.environ.get('APPSEC_API_TOKEN','')).encode()): raise HTTPException(401,'Unauthorized')
def jpath(j):
    if not jobid(j) or not (STATE/(j+'.json')).is_file(): raise HTTPException(404,'Job not found')
    return STATE/(j+'.json')
def update(j,**fields):
    with LOCK:
        p=jpath(j); d=read(p); d.update(fields,updated_at=now()); write(p,d)
def execute(d):
    j=d['job_id']; root=SNAP/j; src=root/'source'
    try:
        repo=read(CONFIG)[d['repository']]; update(j,status='fetching')
        m=fetch(repo['remote'],d['commit_sha'],src,repo['key']); write(root/'ready.json',m); update(j,status='scanning')
        deadline=time.monotonic()+int(os.getenv('SCAN_WAIT_SECONDS','4200')); rp=RESULTS/(j+'.json')
        while not rp.exists():
            if STOP.wait(2) or time.monotonic()>deadline: raise TimeoutError('scan wait exceeded')
        r=safe_read(rp); scans=r['scanners']; update(j,status='reviewing')
        ai=review(src,m,scans,repo.get('allow_model_source',False) is True)
        findings=[{**f,'status':'candidate'} for s in scans for f in s['findings']]+ai['findings']; counts=dict(Counter(f['severity'] for f in findings))
        partial=bool(m['gaps'] or r.get('error') or ai['status']!='ok' or not scans or any(s['status'] not in ('ok','not_applicable') for s in scans))
        report={'schema_version':'1.0','job_id':j,'repository':d['repository'],'commit_sha':d['commit_sha'],'target_environment':d['target_environment'],'created_at':d['created_at'],'finished_at':now(),'snapshot':{'file_count':len(m['files']),'total_bytes':m['total_bytes'],'manifest_sha256':sha(root/'ready.json'),'gaps':m['gaps']},'scan_provenance':{k:r.get(k) for k in ('rule_sha256','scanner_policy_sha256','trivy_db_updated_at')},'scanners':[{k:v for k,v in s.items() if k!='findings'} for s in scans],'ai_review':{k:v for k,v in ai.items() if k!='findings'},'findings':findings,'candidate_counts':counts,'status':'partial' if partial else 'completed','recommendation':'REVIEW_REQUIRED','limitations':['Static snapshot only; no build, DAST, Git history, runtime or cross-file completeness guarantee. Findings are candidates, not verified vulnerabilities.']}
        write(STATE/(j+'.report.json'),report); update(j,status=report['status'],candidate_counts=counts)
    except Exception as e: update(j,status='failed',error=type(e).__name__+'; see operator diagnostics and rerun')
    finally:
        # Keep snapshot on failed scanner wait to avoid race; operator cleans after stopping services.
        if (RESULTS/(j+'.json')).exists(): shutil.rmtree(root,ignore_errors=True)
def worker():
    while not STOP.is_set():
        pending=[read(p) for p in STATE.glob('*.json') if jobid(p.stem)]
        queued=sorted((d for d in pending if d['status']=='queued'),key=lambda d:d['created_at'])
        if queued: execute(queued[0])
        else: STOP.wait(1)
@asynccontextmanager
async def lifespan(app):
    if len(os.getenv('APPSEC_API_TOKEN',''))<32 or len(os.getenv('OPENCLAW_GATEWAY_TOKEN',''))<32: raise RuntimeError('Configure strong tokens')
    read(CONFIG); STATE.mkdir(exist_ok=True,parents=True); SNAP.mkdir(exist_ok=True,parents=True)
    for p in STATE.glob('*.json'):
        if jobid(p.stem) and read(p)['status'] in ACTIVE: update(p.stem,status='failed',error='Interrupted by service restart; submit new job')
    STOP.clear(); t=threading.Thread(target=worker,daemon=True); t.start(); yield; STOP.set(); t.join(3)
app=FastAPI(title='Independent AppSec API',version='1.0',lifespan=lifespan,docs_url=None,redoc_url=None,openapi_url=None)
class Request(BaseModel):
    model_config=ConfigDict(extra='forbid')
    repository:str=Field(min_length=1,max_length=80,pattern=r'^[a-zA-Z0-9_-]+$')
    commit_sha:str=Field(pattern=r'^[a-f0-9]{40}$')
    target_environment:str=Field(default='stage',pattern=r'^(stage|production)$')
@app.get('/healthz')
def health(): return {'status':'ok','note':'API liveness only; scanners and model require smoke test'}
@app.post('/v1/scans',status_code=202,dependencies=[Depends(auth)])
def submit(req:Request):
    if req.repository not in read(CONFIG): raise HTTPException(404,'Repository not allowed')
    with LOCK:
        n=sum(read(p)['status'] in ACTIVE for p in STATE.glob('*.json') if jobid(p.stem))
        if n>=int(os.getenv('MAX_QUEUE','5')): raise HTTPException(429,'Queue full')
        j=uuid.uuid4().hex; d={'job_id':j,**req.model_dump(),'status':'queued','created_at':now(),'updated_at':now()}; write(STATE/(j+'.json'),d)
    return d
@app.get('/v1/scans/{j}',dependencies=[Depends(auth)])
def status(j:str): return read(jpath(j))
@app.get('/v1/scans/{j}/report',dependencies=[Depends(auth)])
def report(j:str):
    jpath(j); p=STATE/(j+'.report.json')
    if not p.is_file(): raise HTTPException(409,'Report not ready')
    return read(p)
