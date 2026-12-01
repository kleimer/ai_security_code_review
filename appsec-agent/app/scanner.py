import os, sys, time, tempfile, subprocess, shutil, signal, re, json
from pathlib import Path
from common import read,write,now,jobid,clean,relpath,sha
ROOT=Path(os.getenv('SNAPSHOTS','/snapshots')); OUT=Path(os.getenv('SCAN_RESULTS','/scan-results')); POLICY=Path('/policy'); RULES=Path('/rules'); LIMIT=int(os.getenv('SCANNER_TIMEOUT','900'))

def path_of(s,root):
    s=str(s or ''); prefix=str(root)+'/'
    if s.startswith(prefix): s=s[len(prefix):]
    if s.startswith('./'): s=s[2:]
    return s if relpath(s) else '(unknown)'
def finding(tool, rule, path, line=0, severity='UNKNOWN', title='', extra=None):
    sev=str(severity).upper(); sev={'ERROR':'HIGH','WARNING':'MEDIUM','INFO':'LOW'}.get(sev,sev)
    if sev not in ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'): sev='UNKNOWN'
    return {'scanner':tool,'rule':clean(rule,200),'path':path,'line':max(0,int(line or 0)), 'severity':sev,'title':clean(title,400),'metadata':extra or {}}

def normalize(name,data,root):
    result=[]; gaps=[]
    if name=='semgrep':
        if not isinstance(data.get('results'),list): raise ValueError('invalid semgrep output')
        for f in data['results']:
            e=f.get('extra',{}); result.append(finding(name,f['check_id'],path_of(f['path'],root),f.get('start',{}).get('line'),e.get('severity'),'Semgrep rule match; inspect source at location'))
        for e in data.get('errors',[]): gaps.append('Semgrep reported analysis error: '+clean(e.get('type','unknown'),100))
        for e in data.get('paths',{}).get('skipped',[]): gaps.append('Semgrep skipped: '+path_of(e.get('path'),root))
    elif name=='bandit':
        if not isinstance(data.get('results'),list): raise ValueError('invalid bandit output')
        for f in data['results']: result.append(finding(name,f['test_id'],path_of(f['filename'],root),f['line_number'],f['issue_severity'],f['issue_text'],{'confidence':f.get('issue_confidence')}))
        if data.get('errors'): gaps.append('Bandit reported parse errors')
    elif name=='gitleaks':
        if not isinstance(data,list): raise ValueError('invalid gitleaks output')
        for f in data: result.append(finding(name,f['RuleID'],path_of(f['File'],root),f.get('StartLine'),'HIGH','Potential secret; value withheld'))
    elif name=='trivy':
        if not isinstance(data,dict) or 'SchemaVersion' not in data: raise ValueError('invalid trivy output')
        for r in data.get('Results') or []:
            p=path_of(r.get('Target'),root)
            for f in r.get('Vulnerabilities') or []: result.append(finding(name,f['VulnerabilityID'],p,0,f.get('Severity'),f.get('Title'),{k:clean(f.get(k),200) for k in ('PkgName','InstalledVersion','FixedVersion')}))
            for f in r.get('Misconfigurations') or []: result.append(finding(name,f['ID'],p,(f.get('CauseMetadata') or {}).get('StartLine'),f.get('Severity'),f.get('Title')))
    return result,gaps

def run(name,cmd,allowed,root,output):
    started=now(); res={'name':name,'started_at':started,'status':'error','findings':[],'gaps':[]}
    with tempfile.TemporaryDirectory() as td:
        work=Path(td); raw=work/'raw.json'; env={'PATH':os.environ['PATH'],'HOME':td,'TMPDIR':td,'SEMGREP_SEND_METRICS':'off','SEMGREP_ENABLE_VERSION_CHECK':'0','GITLEAKS_CONFIG':str(POLICY/'gitleaks.toml')}
        cmd=[str(x).replace('@RAW@',str(raw)) for x in cmd]
        try:
            # No raw reports leave worker; never return stdout/stderr which may contain secrets.
            with (work/'stdout').open('wb') as stdout,(work/'stderr').open('wb') as stderr:
                p=subprocess.Popen(cmd,cwd=td,env=env,stdout=stdout,stderr=stderr,start_new_session=True)
                try: rc=p.wait(timeout=LIMIT)
                except subprocess.TimeoutExpired:
                    os.killpg(p.pid,signal.SIGKILL); p.wait(); raise TimeoutError()
            res['exit_code']=rc
            if rc not in allowed: raise ValueError('unexpected scanner exit')
            target=raw if raw.exists() else work/'stdout'
            if target.stat().st_size>64*1024*1024: raise ValueError('report exceeds cap')
            data=json.loads(target.read_text()); res['findings'],res['gaps']=normalize(name,data,root)
            # Nonempty stderr may include routine status; explicitly note selected warning types without echoing it.
            err=(work/'stderr').read_text(errors='replace')[:200000]
            if re.search(r'(?im)\b(error|failed|unable to|skipping|skipped)\b',err): res['gaps'].append('Scanner emitted error/skip-like diagnostics; inspect locally in a controlled rerun')
            if name=='semgrep':
                res['scanned_paths']=[path_of(p,root) for p in data.get('paths',{}).get('scanned',[])]
            res['status']='partial' if res['gaps'] else 'ok'
        except Exception as e: res['gaps'].append(type(e).__name__+' during scanner execution; results not treated as clean')
    try:
        version=subprocess.check_output([cmd[0],'version' if name in ('gitleaks','trivy') else '--version'],stderr=subprocess.DEVNULL,timeout=10).decode(errors='replace').splitlines()[0]
        res['version']=clean(version,200)
    except Exception: res['version']='unavailable'
    res['finished_at']=now(); return res

def scan(root, manifest):
    # Copy source to disposable worker scratch so repo-controlled ignore files cannot disable core checks.
    with tempfile.TemporaryDirectory() as t:
        target=Path(t)/'src'; shutil.copytree(root,target)
        for p in target.rglob('*'):
            if p.is_file() and p.name in ('.semgrepignore','.gitleaksignore','.gitleaks.toml','.trivyignore','.trivyignore.yaml','trivy.yaml','.bandit'):
                p.unlink()
        cmds=[('semgrep',['semgrep','scan','--config',RULES,'--metrics','off','--disable-version-check','--disable-nosem','--no-git-ignore','--max-target-bytes','0','--json','--jobs','2',target],{0}),('gitleaks',['gitleaks','dir','--config',POLICY/'gitleaks.toml','--gitleaks-ignore-path',POLICY/'empty.ignore','--ignore-gitleaks-allow','--redact=100','--report-format','json','--report-path','@RAW@','--exit-code','10',target],{0,10}),('trivy',['trivy','fs','--config',POLICY/'trivy.yaml','--ignorefile',POLICY/'empty.ignore','--cache-dir','/db','--skip-db-update','--skip-java-db-update','--skip-check-update','--offline-scan','--skip-version-check','--scanners','vuln,misconfig','--format','json','--exit-code','0',target],{0})]
        if any(x['path'].endswith('.py') for x in manifest['files']): cmds.append(('bandit',['bandit','-r',target,'--ignore-nosec','-f','json'],{0,1}))
        else: cmds.append(('bandit',None,set()))
        out=[]
        for name,cmd,allowed in cmds:
            if not cmd: out.append({'name':name,'status':'not_applicable','findings':[],'gaps':[]}); continue
            if name=='semgrep' and not list(RULES.glob('*.y*ml')): out.append({'name':name,'status':'error','findings':[],'gaps':['No approved Semgrep rules installed']}); continue
            if name=='trivy':
                try:
                    from datetime import datetime,timezone,timedelta
                    ts=read('/db/db/metadata.json')['UpdatedAt']; dt=datetime.fromisoformat(ts.replace('Z','+00:00'))
                    if datetime.now(timezone.utc)-dt>timedelta(hours=int(os.getenv('MAX_DB_AGE_HOURS','48'))): raise ValueError()
                except Exception: out.append({'name':name,'status':'error','findings':[],'gaps':['Trivy DB missing or stale']}); continue
            out.append(run(name,cmd,allowed,target,None))
        # Map normalized paths back to the snapshot, do not trust content of scanner output as instructions.
        return {'scanners':out,'finished_at':now(),'rule_sha256':{p.name:sha(p) for p in RULES.glob('*.y*ml') if p.is_file()},'scanner_policy_sha256':{p.name:sha(p) for p in POLICY.iterdir() if p.is_file()},'trivy_db_updated_at':read('/db/db/metadata.json').get('UpdatedAt') if Path('/db/db/metadata.json').is_file() else None}

def main():
    os.umask(0o022)
    OUT.mkdir(exist_ok=True,parents=True)
    while True:
        for d in sorted(ROOT.iterdir()):
            if not d.is_dir() or not jobid(d.name) or not (d/'ready.json').is_file() or (OUT/(d.name+'.json')).exists(): continue
            try: result=scan(d/'source',read(d/'ready.json'))
            except Exception as e: result={'scanners':[],'error':type(e).__name__,'finished_at':now()}
            write(OUT/(d.name+'.json'),result)
        time.sleep(2)
if __name__=='__main__': main()
