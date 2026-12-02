"use strict";
function evaluate(x){const seen=new Set();let sum=0;for(const e of x.events){if(!seen.has(e.id)){seen.add(e.id);sum+=e.units;}}return sum;}
module.exports = { evaluate };
