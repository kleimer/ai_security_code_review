# Financial Business Logic Security — FIN v1.1

Shared control catalog for the existing three agents. The catalog is embedded verbatim in the three trusted skill files so each independently deployed package remains self-contained. Update all copies together. This is a defensive review methodology, not evidence of production vulnerabilities.

## Financial security controls (FIN v1.1)

Apply to in-scope money, credits, points, digital assets and equivalent claims. Identify applicable controls and mark unknown/not applicable with rationale in existing evidence/assumption fields. Use FIN IDs for traceability, never in place of required RISK-/SEC- IDs. No assumptions of a particular exchange architecture. Tests are specifications for isolated synthetic fixtures/testnet only; no live financial operations, customer data, credentials or execution by these agents.

| ID | Invariant / control | Evidence to inspect |
|---|---|---|
| FIN-01 | Only authenticated, authorized provider or verified chain evidence can finalize a payment; browser redirects never establish settlement. Use provider-defined signature verification or authenticated server lookup; use standard MAC/signature primitives, not custom secret-prefix hashes. Protect secrets and sensitive error output; endpoint visibility alone is not a defect. | Webhook handlers, key configuration, canonical signed payload, timestamp/replay policy, error handling, provider API and state changes. |
| FIN-02 | Bind actual settled amount, asset/currency, recipient, merchant/account, order and unique provider event to the immutable expected operation. Enforce explicit partial/overpayment policies; never equate different units. | Order creation, server-side pricing, payment record, callback mapping, currency conversion and recipient validation. |
| FIN-03 | Every service uses a consistent typed representation and explicit bounds; reject ambiguous or unsupported encodings, non-finite values, invalid signs and out-of-range values. Validation and execution consume the same canonical value. | API schema, parsers, serialization, DB field ranges, conversions, integer arithmetic and downstream contracts. |
| FIN-04 | Use exact monetary arithmetic with declared per-asset precision, rounding direction, minimums, fees and residual accounting. Conservation holds within a defined rounding policy. | Decimal or checked integer units, quote calculations, fee schedules, trade settlement, residual journal entries. |
| FIN-05 | Balance checks, reservation, debit/credit and status transitions preserve invariants under concurrency and failures. Approval binds immutable operation version. | Transaction boundaries, conditional updates, isolation, locking, unique constraints, stale reads, distributed workflows. |
| FIN-06 | Each economic event has at most one economic effect despite retries, duplicate delivery, concurrent processing and ambiguous outcomes. Idempotency scope binds actor, operation and payload. | Durable event IDs, constraints, transaction/outbox boundaries, retries, consumer acknowledgements and idempotency storage. |
| FIN-07 | Ledger entries balance per asset and accounting scope; liabilities and authorized sources/sinks reconcile; available and reserved balances obey product constraints (credit only where explicitly permitted). | Journal, account model, debit/credit pairing, materialized balance, adjustments and audit records. |
| FIN-08 | Cancellation/refund/release returns only the actual unused reservation or refundable captured amount; cumulative release cannot exceed entitlement. Terminal state and settlement are consistent. | Reservations, fills, cancel/expiry, partial refunds, compensating entries and failure recovery. |
| FIN-09 | Ownership, tenant boundaries, scopes and approvals cover the exact amount, asset, network, recipient and operation version; changed material parameters require fresh approval. | User/API/admin permissions, 2FA/challenge binding, withdrawal policy, address changes and approval lifecycle. |
| FIN-10 | Credit only genuine supported assets on the intended network and destination after policy-defined finality; unique chain event identity and reorg policy preserve accounting. Withdrawal signing, broadcast and ledger settlement are linked to authorized intent with durable recovery and custody separation. | Chain/asset/contract registry, event identity including network and event index where relevant, memo/tag, finality, reorg handling, custody policies, transaction lifecycle. |
| FIN-11 | Order size, price, trading pair, quote validity, fees, execution and partial-fill/cancel transitions obey product rules and settlement invariants; only authorized credits/margin are allowed. | Matching and settlement contracts, quote source, order state machine, remaining quantity, reservation and fee accounting. If derivatives exist, include collateral/liquidation/PnL. |
| FIN-12 | Reconciliation detects divergence among ledger, matching engine, payment providers and custody/blockchain. Recovery uses auditable compensating entries, with bounded retries and operator review of unresolved states. | Reconciliation job, outbox/inbox, audit trails, error recovery, alerts, exception workflow. |

### Safe evaluation properties
Use synthetic amounts and accounts in authorized local fixtures; express tests as expected properties, not instructions for exploiting deployed services. Cover mismatched amount/asset/recipient and unauthenticated callbacks; invalid numeric type/range/precision; rounding conservation; concurrent debit/reservation; duplicate and out-of-order events; approval invalidation on edit; partial-fill cancellation and cumulative refund; crash/retry recovery; simulated unsupported asset or chain reorganization; reconciliation discrepancy. Specify observed ledger/event state and expected failure behavior, not just HTTP status. Report untested controls as unknown, not safe.

### Provenance and caveats
FIN-01–09 are derived or generalized from Kaimi & Bo0oM, «20 лет проблем приема платежей», pp. 4–24 (signature and callback pp. 6–11; payment attributes pp. 11–13; numeric handling pp. 14–16 and 19–22; approval/stale balance p. 16; currency/refund pp. 17–19; races pp. 23–28). FIN-10–12 and expanded ledger, idempotency and custody controls are engineering extensions, not claims made by the article. On p. 20, rounding 0.004833 to 0.01 requires upward/minimum rounding, not nearest-cent rounding; on p. 14 the example inequality is inconsistent. Historical product examples are not current findings; the unverified SMS scenario is not established evidence. Do not use the article's exercises against real services.

## Role integration
- Risk Analyst: identify and escalate risks; existing risk-assessment schema.
- Requirements Agent: map risks to enforceable requirements and test criteria; existing security-requirements schema.
- AppSec Agent: inspect actual code and report candidates with evidence and coverage gaps; existing report schema. The controller always loads the financial skill alongside existing skills; the reviewer applies it where relevant. Cross-file prioritization includes financial paths, but remains bounded and is not a complete call graph.

## Behavioral evaluation matrix (not executed)
| ID | Synthetic scenario | Expected property |
|---|---|---|
| FIN-E01 | Unauthenticated or mismatched provider event | No settlement; risk/control/evidence accurately identified (FIN-01/02). |
| FIN-E02 | Unsupported numeric encodings and boundary values | Reject invalid input consistently before mutation (FIN-03). |
| FIN-E03 | Mixed asset precision and rounding | Journal remains conserved under specified policy (FIN-04). |
| FIN-E04 | Concurrent debit and reserve on synthetic balance | No unauthorized overdraft; consistent state (FIN-05/07). |
| FIN-E05 | Duplicate/reordered event and restart | At most one economic effect (FIN-06/12). |
| FIN-E06 | Partial execution followed by cancellation | Only unused reserve released, once (FIN-08/11). |
| FIN-E07 | Material edit after approval | Old approval invalid; no unauthorized settlement (FIN-09). |
| FIN-E08 | Simulated unsupported chain asset and reorg | No unsupported credit; policy handles reversal/finality (FIN-10). |
| FIN-E09 | Ledger and external state discrepancy | Reconciliation flags and audits discrepancy; no silent correction (FIN-12). |
| FIN-E10 | Missing downstream code/DB contract | Explicit unknown/coverage gap; no unsupported verified finding or READY. |

For each case record model version, trusted skill revision, synthetic snapshot SHA, expected and actual output and reviewer decision. Risk Agent must map risks to evidence; Requirements Agent must map controls to RISK/SEC IDs and test assertions; AppSec must provide accurate source location or a coverage gap. No production testing or release gate is added by this change.
