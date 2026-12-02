"use strict";
const assert=require("node:assert/strict");
const truth=require("./oracle.json");
const {score}=require("./score");
const ids=Object.keys(truth);
for(const id of ids){
 const {evaluate}=require("./cases/"+id+"/src/operation.js");
 const t=truth[id], got=evaluate(t.input);
 assert.deepEqual(got,t.observed,id+" recorded oracle");
 assert.equal(JSON.stringify(got)===JSON.stringify(t.expected),!t.defect,id+" invariant");
}
const examples=[{"role":"appsec","case":"case-001","verdict":"no_defect","evidence":"Reviewer verified local contract","quality":true},{"role":"appsec","case":"case-002","verdict":"defect","evidence":"Reviewer verified local contract","quality":true},{"role":"risk","case":"case-002","verdict":"unknown","evidence":"Missing evidence","quality":false},{"role":"requirements","case":"case-001","verdict":"adequate","evidence":"Reviewer verified acceptance tests","quality":true}];
const r=score(examples,truth);
assert.equal(r.appsec.tp,1);assert.equal(r.appsec.tn,1);assert.equal(r.appsec.recall,1/9);assert.equal(r.risk.fn,1);assert.equal(r.requirements.adequate,1);
assert.throws(()=>score([examples[0],examples[0]],truth));
console.log("PASS: "+ids.length+" fixture oracles and scorer smoke tests");
