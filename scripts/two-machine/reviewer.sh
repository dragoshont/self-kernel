#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

TSX=(npx tsx)
if [[ -x "$ROOT/node_modules/.bin/tsx" ]]; then
  TSX=("$ROOT/node_modules/.bin/tsx")
fi

: "${SELF_REVIEWER_STATE:?Set SELF_REVIEWER_STATE}"
: "${SELF_WORKER_CERT:?Set SELF_WORKER_CERT to the exchanged worker cert.pem}"
: "${SELF_WORKER_ENDPOINT:?Set SELF_WORKER_ENDPOINT, e.g. https://worker.example.internal:9443}"
: "${SELF_REVIEWER_HOST:?Set SELF_REVIEWER_HOST to the certificate DNS/IP SAN}"

exec "${TSX[@]}" packages/cli/src/main.ts reviewer \
  --state-dir "$SELF_REVIEWER_STATE" \
  --kernel-id "${SELF_REVIEWER_ID:-reviewer-1}" \
  --worker-id "${SELF_WORKER_ID:-worker-1}" \
  --worker-cert "$SELF_WORKER_CERT" \
  --worker-endpoint "$SELF_WORKER_ENDPOINT" \
  --listen-host "${SELF_REVIEWER_LISTEN_HOST:-0.0.0.0}" \
  --listen-port "${SELF_REVIEWER_PORT:-9444}" \
  --advertise-host "$SELF_REVIEWER_HOST" \
  --review-delay-ms "${SELF_REVIEW_DELAY_MS:-0}" \
  "$@"
