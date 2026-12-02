"use strict";
function evaluate(x){return {alert:x.ledger!==x.external,ledger:x.ledger};}
module.exports = { evaluate };
