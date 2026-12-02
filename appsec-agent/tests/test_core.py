import sys, os, json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
import pytest
from common import relpath,commitid,jobid,write,read
from scanner import normalize
from review import chunks,validate,review
from fetch import fetch

def test_paths():
    assert relpath('src/main.py') and not relpath('../secret') and not relpath('/etc/passwd') and not relpath('a/.git/config') and not relpath('a\\b')
def test_ids():
    assert commitid('a'*40) and not commitid('main') and jobid('b'*32) and not jobid('../x')
def test_atomic(tmp_path):
    p=tmp_path/'x.json';write(p,{'a':1});assert read(p)=={'a':1}
def test_secret_normalization(tmp_path):
    f,g=normalize('gitleaks',[{'RuleID':'rule','File':str(tmp_path/'a.py'),'StartLine':2,'Secret':'DO_NOT_LEAK'}],tmp_path);assert f[0]['path']=='a.py' and 'DO_NOT_LEAK' not in json.dumps(f) and not g
def test_semgrep_gaps(tmp_path):
    f,g=normalize('semgrep',{'results':[],'errors':[{'type':'ParseError'}]},tmp_path);assert not f and g
def test_bandit(tmp_path):
    f,g=normalize('bandit',{'results':[{'test_id':'B101','filename':str(tmp_path/'a.py'),'line_number':1,'issue_severity':'LOW','issue_text':'assert','issue_confidence':'HIGH'}]},tmp_path);assert f[0]['severity']=='LOW'
def test_trivy(tmp_path):
    f,g=normalize('trivy',{'SchemaVersion':2,'Results':[{'Target':'package-lock.json','Vulnerabilities':[{'VulnerabilityID':'CVE-TEST','Severity':'HIGH','PkgName':'foo'}]}]},tmp_path);assert f[0]['metadata']['PkgName']=='foo'
def test_chunks(tmp_path):
    for name,content in [('a.py','password = "test-password-123"\nprint(1)'),('b.py','print(2)'),('.env','secret=123')]: (tmp_path/name).write_text(content)
    m={'files':[{'path':p.name} for p in tmp_path.iterdir()]};b,g=chunks(tmp_path,m,{'b.py'});s=json.dumps(b);assert 'test-password-123' not in s and 'print(1)' in s and 'print(2)' not in s and g
def test_model_location():
    f={'title':'x','path':'a.py','line':3,'severity':'HIGH','cwe':'CWE-1','confidence':'low','reason':'x','recommendation':'x'}
    b=[{'path':'a.py','start':1,'end':2}]
    with pytest.raises(ValueError): validate({'findings':[f],'coverage_notes':[]},b)
    f['line']=1;assert validate({'findings':[f],'coverage_notes':[]},b)[0][0]['status']=='candidate'
def test_source_optin(tmp_path):
    assert review(tmp_path,{},[],False)['status']=='disabled' and review(tmp_path,{},[],True)['status']=='error'
def test_remote_reject(tmp_path):
    with pytest.raises(ValueError): fetch('file:///etc/passwd','a'*40,tmp_path,'x')
def test_result_symlink(tmp_path):
    from api import safe_read
    p=tmp_path/'file';p.write_text('{}');q=tmp_path/'link';q.symlink_to(p)
    with pytest.raises(OSError): safe_read(q)

def test_api_contract(tmp_path,monkeypatch):
    import api
    from fastapi.testclient import TestClient
    state=tmp_path/'state';snap=tmp_path/'snap';scan=tmp_path/'scan';scan.mkdir();conf=tmp_path/'config.json'
    conf.write_text(json.dumps({'fixture':{'remote':'ssh://git@example.org/a.git','key':'fixture','allow_model_source':False}}))
    for k,v in [('STATE',state),('SNAP',snap),('RESULTS',scan),('CONFIG',conf)]: monkeypatch.setattr(api,k,v)
    monkeypatch.setenv('APPSEC_API_TOKEN','a'*64);monkeypatch.setenv('OPENCLAW_GATEWAY_TOKEN','b'*64)
    def fake_fetch(remote,commit,dest,key):
        dest.mkdir(parents=True);(dest/'a.py').write_text('print(1)')
        write(scan/(dest.parent.name+'.json'),{'scanners':[{'name':'gitleaks','status':'ok','findings':[],'gaps':[]}]})
        return {'files':[{'path':'a.py','bytes':8,'sha256':'a'*64}],'gaps':[],'total_bytes':8}
    monkeypatch.setattr(api,'fetch',fake_fetch)
    h={'Authorization':'Bearer '+'a'*64};payload={'repository':'fixture','commit_sha':'c'*40}
    with TestClient(api.app) as c:
        assert c.post('/v1/scans',json=payload).status_code==401
        assert c.post('/v1/scans',json={**payload,'remote':'file:///etc/passwd'},headers=h).status_code==422
        assert c.post('/v1/scans',json={**payload,'repository':'unknown'},headers=h).status_code==404
        assert c.post('/v1/scans',json={**payload,'commit_sha':'main'},headers=h).status_code==422
        r=c.post('/v1/scans',json=payload,headers=h);assert r.status_code==202; j=r.json()['job_id']
        import time
        for _ in range(30):
            z=c.get(f'/v1/scans/{j}',headers=h).json()
            if z['status'] in ('partial','completed','failed'): break
            time.sleep(.1)
        assert z['status']=='partial';report=c.get(f'/v1/scans/{j}/report',headers=h).json();assert report['commit_sha']=='c'*40 and report['recommendation']=='REVIEW_REQUIRED'


def test_financial_skill_loaded(monkeypatch):
    import review as review_module
    monkeypatch.setattr(review_module, 'AGENT_CONFIG', Path(__file__).resolve().parents[1] / 'workspace')
    skills = review_module.selected_skills([])
    content = skills['financial-security-review']
    assert all(f'FIN-{i:02d}' in content for i in range(1, 13))
    assert 'coverage_notes' in content
