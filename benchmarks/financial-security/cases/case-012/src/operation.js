"use strict";
function evaluate(x){return x.closed?0:x.reserved-x.filled;}
module.exports = { evaluate };
