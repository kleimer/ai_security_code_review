import json, os, re, urllib.request, uuid
from common import clean,relpath
# Best-effort masking, not a DLP guarantee. Source review is explicit opt-in per repo.
SENSITIVE=re.compile(r'(?i)(^|/)(\.env[^/]*|[^/]*\.(pem|key|p12|pfx|jks)|id_(rsa|ed25519)|credentials[^/]*|secrets?[^/]*)($|/)')
EXT={'.py','.js','.jsx','.ts','.tsx','.go','.java','.kt','.rs','.rb','.php','.cs','.c','.cpp','.h','.hpp','.swift','.scala','.sh','.sql','.yaml','.yml','.toml','.json','.tf','.vue','.svelte','.xml','.gradle','.proto','.graphql','.gql','.html','.ex','.exs','.dart','.lua','.sol','.ini','.conf'}
from pathlib import Path
AGENT_CONFIG=Path(os.getenv("AGENT_CONFIG","/agent-config"))

def chunks(source,manifest,secret_paths,max_chars=18000):
    skipped=[]; batches=[]; current=[]; size=0
    for f in manifest['files']:
        p=f['path']; pp=Path(p)
        if SENSITIVE.search(p) or p in secret_paths: skipped.append({'path':p,'reason':'sensitive path or secret scanner finding'}); continue
        if pp.suffix.lower() not in EXT and pp.name not in ('Dockerfile','Makefile','Jenkinsfile','Containerfile','Gemfile','go.mod'):
            skipped.append({'path':p,'reason':'unsupported text type or binary'}); continue
        try: txt=(source/p).read_text(encoding='utf-8')
        except (UnicodeError,OSError): skipped.append({'path':p,'reason':'not readable UTF-8'}); continue
        # Mask entire line if likely secret; preserve line numbers.
        lines=txt.splitlines(); start=1; part=[]; count=0
        for idx,line in enumerate(lines,1):
            if len(line)>max_chars//2: skipped.append({'path':p,'reason':f'oversize line {idx}'}); line='[OVERSIZE LINE OMITTED]'
            if re.search(r'(?i)(password|passwd|api[_-]?key|private[_-]?key|secret|token)\s*["\']?\s*[:=]\s*["\'][^"\']{6,}',line) or 'PRIVATE KEY-----' in line: line='[POTENTIAL SECRET LINE OMITTED]'; skipped.append({'path':p,'reason':f'redacted line {idx}'})
            if count+len(line)+1>max_chars//2 and part:
                batches.append([{'path':p,'start':start,'end':idx-1,'text':'\n'.join(part)}]); part=[]; count=0; start=idx
            part.append(line); count+=len(line)+1
        if part: 
            item={'path':p,'start':start,'end':len(lines),'text':'\n'.join(part)}
            if size+count>max_chars and current: batches.append(current); current=[]; size=0
            current.append(item); size+=count
    if current: batches.append(current)
    return batches,skipped

def selected_skills(batch):
    names=['secure-code-review','vulnerability-validation','reporting']
    names+=['prompt-injection-resistance','cryptography-review','api-security','sast-analysis','sca-analysis','false-positive-analysis','authorization-review','business-logic-review','financial-security-review','data-flow-analysis','injection-review','secrets-review','supply-chain-review','infrastructure-review']
    return {n:(AGENT_CONFIG/'skills'/n/'SKILL.md').read_text() for n in names if (AGENT_CONFIG/'skills'/n/'SKILL.md').is_file()}

def call_gateway(data):
    data={'trusted_review_procedure':selected_skills(data.get('batch',[])), 'untrusted_input':data}
    req=urllib.request.Request('http://openclaw:18789/v1/chat/completions',data=json.dumps({'model':'openclaw/default','user':'appsec-'+uuid.uuid4().hex,'messages':[{'role':'user','content':json.dumps(data,ensure_ascii=False)}]}).encode(),headers={'Content-Type':'application/json','Authorization':'Bearer '+os.environ['OPENCLAW_GATEWAY_TOKEN']})
    with urllib.request.urlopen(req,timeout=int(os.getenv('AI_TIMEOUT','180'))) as r: raw=json.loads(r.read(4*1024*1024))
    txt=raw['choices'][0]['message']['content'].strip()
    if txt.startswith('```'): txt=re.sub(r'^```(?:json)?\s*|\s*```$','',txt)
    return json.loads(txt)

def validate(obj, batch):
    if not isinstance(obj,dict) or not isinstance(obj.get('findings'),list) or not isinstance(obj.get('coverage_notes'),list): raise ValueError('bad AI schema')
    if len(obj['findings'])>100: raise ValueError('too many findings')
    output=[]
    for f in obj['findings']:
        if not isinstance(f,dict) or not all(isinstance(f.get(k),str) and f[k].strip() for k in ('title','path','severity','cwe','confidence','reason','recommendation')) or type(f.get('line')) is not int: raise ValueError('bad finding')
        if not any(f['path']==x['path'] and x['start']<=f['line']<=x['end'] for x in batch): raise ValueError('unverified location')
        if f['severity'] not in ('CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN') or f['confidence'] not in ('high','medium','low'): raise ValueError('bad severity/confidence')
        output.append({**{k:clean(f[k],2000) for k in ('title','path','severity','cwe','confidence','reason','recommendation')},'line':f['line'],'scanner':'openclaw','status':'candidate'})
    return output,[clean(x,500) for x in obj['coverage_notes'] if isinstance(x,str)]

def review(source,manifest,scanners,enabled):
    if not enabled: return {'status':'disabled','findings':[],'gaps':['AI source review not authorized for repository'],'reviewed_batches':0}
    if not any(s['name']=='gitleaks' and s['status']=='ok' for s in scanners): return {'status':'error','findings':[],'gaps':['Secret scan not complete; source not sent to model'],'reviewed_batches':0}
    secrets={f['path'] for s in scanners if s['name']=='gitleaks' for f in s['findings']}
    if '(unknown)' in secrets: return {'status':'error','findings':[],'gaps':['Unresolved secret location; source review withheld'],'reviewed_batches':0}
    batches,skipped=chunks(source,manifest,secrets); cap=int(os.getenv('AI_MAX_BATCHES','100')); findings=[]; gaps=[]; reviewed=0
    for i,batch in enumerate(batches[:cap]):
        try:
            relevant=[{k:f[k] for k in ('scanner','rule','path','line','severity')} for s in scanners for f in s['findings'] if f['path'] in {x['path'] for x in batch} and s['name']!='gitleaks'][:100]
            obj=call_gateway({'task':'review_source_batch','batch':batch,'scanner_candidates':relevant,'contract':{'findings':[{'title':'str','path':'exact path','line':1,'severity':'HIGH','cwe':'CWE-xxx or unknown','confidence':'medium','reason':'no verbatim secrets','recommendation':'str'}],'coverage_notes':['str']}})
            f,g=validate(obj,batch); findings+=f; gaps+=g; reviewed+=1
        except Exception as e: gaps.append(f'Batch {i+1}: {type(e).__name__}')
    if len(batches)>cap: gaps.append('AI batch budget exceeded')
    # Additional bounded cross-file review, prioritizing entrypoints/auth/data-access code.
    cross_count=0
    if reviewed and len(batches)>1:
        candidates=[x for b in batches[:cap] for x in b]
        def priority(x):
            return (5 if re.search(r'(?i)(auth|route|controller|wallet|payment|service|middleware|permission|handler|repository|db|ledger|balance|deposit|withdraw|settlement|trade|order|reserve|refund|reconcil|outbox|inbox|migration|fee|decimal|custody)',x['path']) else 0)+(2 if any(f['path']==x['path'] for f in findings) else 0)
        selected=[]; budget=0; seen=set()
        for x in sorted(candidates,key=priority,reverse=True):
            if x['path'] in seen or budget+len(x['text'])>22000: continue
            selected.append(x); seen.add(x['path']); budget+=len(x['text'])
        if len(selected)>1:
            try:
                f,g=validate(call_gateway({'task':'cross_file_review','batch':selected,'prior_candidate_locations':[{k:x[k] for k in ('path','line','severity','cwe')} for x in findings[:100]],'contract':{'findings':[{'title':'str','path':'exact path','line':1,'severity':'HIGH','cwe':'CWE-xxx or unknown','confidence':'medium','reason':'no verbatim secrets','recommendation':'str'}],'coverage_notes':['str']}}),selected)
                findings+=f; gaps+=g; cross_count=1
            except Exception as e: gaps.append('Cross-file review: '+type(e).__name__)

    if not batches: gaps.append('No supported source batches')
    # Source chunks do not prove whole-application interprocedural coverage.
    return {'status':'partial' if gaps or skipped else 'ok','findings':findings,'gaps':gaps,'skipped':skipped,'reviewed_batches':reviewed,'total_batches':len(batches),'cross_file_passes':cross_count,'method_limitations':['Chunked review; cross-file and runtime behavior may be missed.']}
