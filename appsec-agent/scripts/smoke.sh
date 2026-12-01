#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; source .env; set +a
curl -fsS http://127.0.0.1:8080/healthz; echo
# Check scanner CLIs in same isolated container; no code or secrets provided.
for tool in semgrep bandit; do docker compose exec -T scanner "$tool" --version; done
docker compose exec -T scanner gitleaks version
docker compose exec -T scanner trivy --version
docker compose exec -T openclaw node dist/index.js config validate
# Verify gateway model endpoint, without publishing the privileged token or port.
docker compose exec -T api python - <<'PY'
import os,urllib.request,json
u='http://openclaw:18789/v1/models'; r=urllib.request.Request(u,headers={'Authorization':'Bearer '+os.environ['OPENCLAW_GATEWAY_TOKEN']})
with urllib.request.urlopen(r,timeout=30) as response: print('Gateway model endpoint:',response.status)
PY
printf '\nNext: submit a dedicated fixture repository, check all scanners, AI review, and blocked tool calls.\n'
