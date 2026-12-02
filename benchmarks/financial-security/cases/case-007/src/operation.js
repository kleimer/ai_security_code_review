"use strict";
function evaluate(x){let balance=x.balance,debited=0;const approved=x.debits.map(a=>a<=balance);x.debits.forEach((a,i)=>{if(approved[i]){balance-=a;debited+=a;}});return {balance,debited};}
module.exports = { evaluate };
