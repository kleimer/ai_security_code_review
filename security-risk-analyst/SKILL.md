---
name: security-risk-analyst
description: Analyze security risks of a development task before coding; identify assets, threats, abuse cases and risk level.
---
# security-risk-analyst
1. Read `instructions.md` from this package (trusted, pinned copy).
2. Read `skills/INDEX.md`; load only relevant skills.
3. Use `schemas/` for inputs/outputs and `guardrails/policy.json` for required runtime controls.
4. Use only approved read-only tools; run `python tools/agent.py validate --task ... --report ...` before handing off.
5. Return the JSON artifact, not a release approval. See README.md.
