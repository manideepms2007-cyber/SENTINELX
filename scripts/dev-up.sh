#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
ENV_FILE="${REPO_ROOT}/.env"
ENV_EXAMPLE="${REPO_ROOT}/.env.example"

if [[ ! -f "${ENV_FILE}" ]]; then
  if [[ ! -f "${ENV_EXAMPLE}" ]]; then
    echo "[ERROR] Neither .env nor .env.example exists in ${REPO_ROOT}" >&2
    exit 1
  fi
  cp "${ENV_EXAMPLE}" "${ENV_FILE}"
  echo "[INFO] Copied .env.example to .env; customize credentials/ports before production use."
fi

RAW_PROFILES="${1:-core}"
IFS=',' read -r -a SPLIT_PROFILES <<< "${RAW_PROFILES}"
PROFILE_ARGS=()
for entry in "${SPLIT_PROFILES[@]}"; do
  trimmed="$(echo "${entry}" | xargs)"
  if [[ -n "${trimmed}" ]]; then
    PROFILE_ARGS+=("--profile" "${trimmed}")
  fi
done

if [[ ${#PROFILE_ARGS[@]} -eq 0 ]]; then
  echo "[ERROR] No valid Compose profile supplied (e.g., core, docs, graph, events, lab, monitoring)." >&2
  exit 1
fi

if ! docker info >/dev/null 2>&1; then
  echo "[ERROR] Docker daemon is not reachable. Start Docker Engine / Docker Desktop and retry." >&2
  exit 1
fi

echo "Starting SentinelX Compose stack: ${RAW_PROFILES}"
docker compose --project-directory "${REPO_ROOT}" "${PROFILE_ARGS[@]}" up -d
