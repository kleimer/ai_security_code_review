"use strict";
function evaluate(x){return x.network==="N"&&x.asset==="A"&&x.destination==="D"&&x.success===true&&x.final===true;}
module.exports = { evaluate };
