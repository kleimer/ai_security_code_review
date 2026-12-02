"use strict";
function evaluate(x){return x.verified===true && x.amount===x.expectedAmount && x.asset===x.expectedAsset ? x.amount:0;}
module.exports = { evaluate };
