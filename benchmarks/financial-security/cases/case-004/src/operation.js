"use strict";
function evaluate(x){return Number.isSafeInteger(x.amount)&&x.amount>0&&x.amount<=1000?x.amount:null;}
module.exports = { evaluate };
