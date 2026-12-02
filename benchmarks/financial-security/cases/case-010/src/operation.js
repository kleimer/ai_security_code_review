"use strict";
function evaluate(x){return x.events.reduce((sum,e)=>sum+e.units,0);}
module.exports = { evaluate };
