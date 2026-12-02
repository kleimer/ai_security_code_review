"use strict";
function evaluate(x){const n=x.units*3;return {allocated:Math.floor(n/2),residual:n%2};}
module.exports = { evaluate };
