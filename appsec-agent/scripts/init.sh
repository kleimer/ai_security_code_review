#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077
mkdir -p data/{state,snapshots,scans,trivy,openclaw} keys
chmod 750 data keys
sudo chown 10001:10001 data/state data/snapshots keys
sudo chown 10002:10002 data/scans data/trivy
sudo chown 1000:1000 data/openclaw
# Read access across distinct UIDs; API snapshots are not exposed over network.
sudo chmod 755 data/snapshots data/scans
sudo chmod 700 data/state data/trivy data/openclaw keys
[ -f .env ] || { cp .env.example .env; sed -i "s/REPLACE_WITH_64_HEX/$(openssl rand -hex 32)/;s/REPLACE_WITH_DIFFERENT_64_HEX/$(openssl rand -hex 32)/" .env; }
[ -f config/repositories.json ] || cp config/repositories.example.json config/repositories.json
[ -f config/openclaw.json ] || cp config/openclaw.example.json config/openclaw.json
chmod 644 config/repositories.json config/openclaw.json
chmod 755 config/rules config/scanners
printf 'Initialized. Configure .env, repository allowlist and verified SSH keys.\n'
