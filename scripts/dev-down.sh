#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

echo "Stopping SentinelX containers while preserving named volumes..."
docker compose --project-directory "${REPO_ROOT}" \
  --profile core --profile docs --profile graph --profile events --profile lab --profile monitoring \
  down
