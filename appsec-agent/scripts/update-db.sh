#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
# Only while idle; scanner cache is not mounted in a container with source during update.
docker compose stop scanner
trap 'docker compose start scanner' EXIT
set -a; source .env; set +a
image=${TRIVY_IMAGE:-ghcr.io/aquasecurity/trivy:0.76.2}
docker run --rm --user 10002:10002 --cap-drop ALL --security-opt no-new-privileges --mount "type=bind,src=$PWD/data/trivy,dst=/db" "$image" image --cache-dir /db --download-db-only
docker run --rm --user 10002:10002 --cap-drop ALL --security-opt no-new-privileges --mount "type=bind,src=$PWD/data/trivy,dst=/db" "$image" image --cache-dir /db --download-java-db-only
