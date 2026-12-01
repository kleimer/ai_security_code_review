import os, re, subprocess, tempfile
from pathlib import Path
from common import commitid, relpath, sha
MAX_FILES=int(os.getenv('MAX_FILES','20000')); MAX_BYTES=int(os.getenv('MAX_SOURCE_BYTES','104857600')); MAX_BLOB=int(os.getenv('MAX_BLOB_BYTES','5242880'))

def fetch(remote, commit, dest, key):
    if not commitid(commit) or not re.fullmatch(r'ssh://git@[A-Za-z0-9.-]+(?::[0-9]{1,5})?/[A-Za-z0-9_./-]+',remote): raise ValueError('Invalid configured remote or commit')
    if not re.fullmatch(r'[a-zA-Z0-9_-]+',key): raise ValueError('Invalid key name')
    env={'PATH':os.environ['PATH'],'HOME':'/tmp','GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_TERMINAL_PROMPT':'0','GIT_SSH_COMMAND':f'ssh -F /dev/null -i /keys/{key} -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/keys/known_hosts -o ConnectTimeout=15 -o ClearAllForwardings=yes','GIT_ALLOW_PROTOCOL':'ssh','GIT_NO_REPLACE_OBJECTS':'1'}
    with tempfile.TemporaryDirectory() as tmp:
        def git(*args): return subprocess.check_output(['git','-c','core.hooksPath=/dev/null','-c','protocol.file.allow=never','-C',tmp,*args],env=env,stderr=subprocess.DEVNULL,timeout=180)
        git('init','--bare'); git('fetch','--no-tags','--depth=1',remote,commit)
        if git('rev-parse','FETCH_HEAD').decode().strip()!=commit or git('cat-file','-t',commit).strip()!=b'commit': raise ValueError('Commit mismatch')
        tree=git('ls-tree','-r','-z',commit).split(b'\0'); entries=[]; gaps=[]; total=0
        if len(tree)>MAX_FILES+1: raise ValueError('File limit exceeded')
        dest.mkdir(parents=True,exist_ok=False)
        for row in tree:
            if not row: continue
            meta,raw=row.split(b'\t',1); mode,kind,oid=meta.decode().split(); path=raw.decode('utf-8','strict')
            if not relpath(path): raise ValueError('Unsafe repository path')
            if mode not in ('100644','100755') or kind!='blob': gaps.append({'path':path,'reason':'symlink or submodule not followed'}); continue
            size=int(git('cat-file','-s',oid)); total+=size
            if total>MAX_BYTES: raise ValueError('Source size limit exceeded')
            if size>MAX_BLOB: gaps.append({'path':path,'reason':'blob exceeds limit'}); continue
            data=git('cat-file','blob',oid); p=dest/path; p.parent.mkdir(parents=True,exist_ok=True); p.write_bytes(data); p.chmod(0o444)
            entries.append({'path':path,'bytes':size,'sha256':sha(p)})
        if not entries: raise ValueError('Empty source snapshot')
        return {'files':entries,'gaps':gaps,'total_bytes':total}
