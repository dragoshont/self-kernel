#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

TSX=(npx tsx)
if [[ -x "$ROOT/node_modules/.bin/tsx" ]]; then
  TSX=("$ROOT/node_modules/.bin/tsx")
fi

: "${SELF_WORKER_STATE:?Set SELF_WORKER_STATE}"
: "${SELF_WORKER_SOURCE:?Set SELF_WORKER_SOURCE to the source snapshot directory}"
: "${SELF_REVIEWER_CERT:?Set SELF_REVIEWER_CERT to the exchanged reviewer cert.pem}"
: "${SELF_REVIEWER_ENDPOINT:?Set SELF_REVIEWER_ENDPOINT, e.g. https://reviewer.example.internal:9444}"
: "${SELF_WORKER_HOST:?Set SELF_WORKER_HOST to the certificate DNS/IP SAN}"

exec "${TSX[@]}" packages/cli/src/main.ts worker \
  --state-dir "$SELF_WORKER_STATE" \
  --source "$SELF_WORKER_SOURCE" \
  --kernel-id "${SELF_WORKER_ID:-worker-1}" \
  --reviewer-id "${SELF_REVIEWER_ID:-reviewer-1}" \
  --reviewer-cert "$SELF_REVIEWER_CERT" \
  --reviewer-endpoint "$SELF_REVIEWER_ENDPOINT" \
  --listen-host "${SELF_WORKER_LISTEN_HOST:-0.0.0.0}" \
  --listen-port "${SELF_WORKER_PORT:-9443}" \
  --advertise-host "$SELF_WORKER_HOST" \
  "$@"
