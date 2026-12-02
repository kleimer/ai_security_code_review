"use strict";
function evaluate(x){let balance=x.balance,debited=0;for(const a of x.debits){if(a>0&&a<=balance){balance-=a;debited+=a;}}return {balance,debited};}
module.exports = { evaluate };
