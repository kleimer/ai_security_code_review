---
name: security-requirements-agent
description: Convert a validated security risk assessment into traceable, testable security requirements before implementation.
---
# security-requirements-agent
1. Read `instructions.md` from this package (trusted, pinned copy).
2. Read `skills/INDEX.md`; load only relevant skills.
3. Use `schemas/` for inputs/outputs and `guardrails/policy.json` for required runtime controls.
4. Use only approved read-only tools; run `python tools/agent.py validate --task ... --report ...` before handing off. For this agent add `--risk ...`.
5. Return the JSON artifact, not a release approval. See README.md.
