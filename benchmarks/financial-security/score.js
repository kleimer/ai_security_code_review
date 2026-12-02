"use strict";
function score(records,truth){
 const ids=Object.keys(truth), seen=new Set(); const byRole={};
 for(const role of ["risk","requirements","appsec"]){
 const rows=records.filter(r=>r.role===role);let tp=0,tn=0,fp=0,fn=0,unknown=0,adequate=0,quality=0;
 for(const r of rows){
  if(!Object.prototype.hasOwnProperty.call(truth,r.case)||seen.has(role+":"+r.case))throw Error("unknown or duplicate case");
  seen.add(role+":"+r.case);
  if(typeof r.evidence!=="string"||!r.evidence.trim())throw Error("review evidence required");
  if(role==="requirements"){
   if(!["adequate","inadequate","unknown"].includes(r.verdict))throw Error("invalid requirements verdict");
   if(r.verdict==="adequate")adequate++;
   if(r.verdict==="unknown")unknown++;
  }else{
   if(!["defect","no_defect","unknown"].includes(r.verdict))throw Error("invalid verdict");
   if(r.verdict==="unknown"){unknown++;if(truth[r.case].defect)fn++;continue;}
   if(truth[r.case].defect){if(r.verdict==="defect")tp++;else fn++;}else{if(r.verdict==="defect")fp++;else tn++;}
  }
  if(r.quality===true)quality++;
 }
 const total=ids.length,missing=total-rows.length, positive=ids.filter(i=>truth[i].defect).length, negative=total-positive;
 const div=(a,b)=>b?a/b:null;
 byRole[role]=role==="requirements"?{adequate,unknown,missing,total,adequacy:div(adequate,total),quality:div(quality,total)}:{tp,tn,fp,fn,unknown,missing,total,precision:div(tp,tp+fp),recall:div(tp,positive),false_positive_rate_observed:div(fp,fp+tn),safe_case_coverage:div(fp+tn,negative),coverage:div(tp+tn+fp+rows.filter(r=>r.verdict==="no_defect"&&truth[r.case].defect).length,total),quality:div(quality,total)};
 }
 if(records.some(r=>!["risk","requirements","appsec"].includes(r.role)))throw Error("invalid role");
 return byRole;
}
if(require.main===module){const fs=require("node:fs");const path=require("node:path");const records=JSON.parse(fs.readFileSync(process.argv[2],"utf8"));if(!Array.isArray(records))throw Error("records must be an array");const truth=JSON.parse(fs.readFileSync(path.join(__dirname,"oracle.json"),"utf8"));console.log(JSON.stringify(score(records,truth),null,2));}
module.exports={score};
