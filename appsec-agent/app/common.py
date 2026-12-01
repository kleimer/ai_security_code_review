import json, os, re, hashlib
from pathlib import Path
from datetime import datetime, timezone

def now(): return datetime.now(timezone.utc).isoformat()
def read(p): return json.loads(Path(p).read_text())
def write(p, obj):
    p=Path(p); p.parent.mkdir(parents=True,exist_ok=True)
    tmp=p.with_suffix('.tmp'); tmp.write_text(json.dumps(obj,ensure_ascii=False,indent=2)); os.replace(tmp,p)
def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def jobid(s): return bool(re.fullmatch(r'[a-f0-9]{32}',s))
def commitid(s): return bool(re.fullmatch(r'[a-f0-9]{40}',s))
def relpath(s):
    return bool(s and not s.startswith('/') and '\\' not in s and all(x not in ('','.','..','.git') for x in s.split('/')) and not any(ord(x)<32 for x in s))
def clean(s, n=1000):
    s=str(s or '')[:n]; return ''.join(c for c in s if ord(c)>=32 or c in '\n\t')
