import copy, importlib.util, tempfile, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parent.parent
spec=importlib.util.spec_from_file_location('agent',ROOT/'tools/agent.py'); a=importlib.util.module_from_spec(spec); spec.loader.exec_module(a)
class ContractTests(unittest.TestCase):
    def setUp(self):
        self.t=a.load(ROOT/'examples/task.json'); self.r=a.load(ROOT/'examples/risk-assessment.json'); self.q=a.load(ROOT/'examples/security-requirements.json'); self.h=a.digest(ROOT/'examples/risk-assessment.json')
    def check(self): a.validate(self.t,self.r if a.IS_RISK else self.q,self.r if not a.IS_RISK else None,self.h)
    def test_valid(self): self.check()
    def test_stale(self):
        self.t['revision']='2'
        with self.assertRaises(ValueError): self.check()
    def test_escalation(self):
        self.r['decision']='ANALYZED'
        with self.assertRaises(ValueError): self.check()
    def test_score(self):
        self.r['risks'][0]['score']=1
        with self.assertRaises(ValueError): self.check()
    def test_requirements(self):
        if a.IS_RISK: self.skipTest('requirements-specific')
        self.q['requirements'][0]['tests']=[]
        with self.assertRaises(ValueError): self.check()
    def test_digest(self):
        if a.IS_RISK: self.skipTest('requirements-specific')
        self.q['risk_assessment_sha256']='0'*64
        with self.assertRaises(ValueError): self.check()
    def test_ready_bypass(self):
        if a.IS_RISK: self.skipTest('requirements-specific')
        self.q['decision']='READY'
        with self.assertRaises(ValueError): self.check()
    def test_scope(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d); (p/'src').mkdir(); (p/'src'/'ok.py').write_text('hello'); (p/'src'/'.env').write_text('hidden'); (p/'out.txt').write_text('outside'); (p/'src'/'link').symlink_to(p/'out.txt')
            tools=a.Tools(p,['src']); self.assertIn('hello',tools.read('src/ok.py',1,1)['text'])
            for f in ['../out.txt','out.txt','src/.env','src/link']:
                with self.assertRaises(ValueError): tools.read(f,1,1)
            self.assertEqual(tools.files()[0],['src/ok.py'])
            with self.assertRaises(ValueError): tools.call('shell',{'command':'ls'})
    def test_calculator(self):
        self.assertEqual(a.calculate(4,5),{'score':20,'severity':'CRITICAL'})
        with self.assertRaises(ValueError): a.calculate(True,5)
if __name__=='__main__': unittest.main()
