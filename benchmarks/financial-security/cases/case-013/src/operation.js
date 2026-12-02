"use strict";
function evaluate(x){return x.owner===x.approvedOwner&&x.revision===x.approvedRevision;}
module.exports = { evaluate };
