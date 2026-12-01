#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Administrative operation only. Review downloaded rules before use; archive hashes.
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
for pack in default owasp-top-ten; do
  curl --fail --silent --show-error --location --proto '=https' --max-time 120 "https://semgrep.dev/c/p/$pack" -o "$tmp/$pack.yaml"
done
sha256sum "$tmp"/*.yaml
printf 'Review the rule packs and licenses, then copy into config/rules/ with mode 644.\n'
for pack in default owasp-top-ten; do cp "$tmp/$pack.yaml" "config/rules/$pack.yaml.pending"; done
