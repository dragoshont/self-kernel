#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGE="${SELF_KERNEL_IMAGE:-self-kernel-reference:0.1-linux}"
OUT="${SELF_LINUX_EVIDENCE_DIR:-$ROOT/evidence/linux-container}"

cd "$ROOT"
mkdir -p "$OUT"
docker build --file Dockerfile.linux --tag "$IMAGE" .
docker run --rm \
  --mount "type=bind,src=$OUT,dst=/app/evidence/linux-container" \
  -e SELF_EVIDENCE_DIR=/app/evidence/linux-container \
  -e SELF_EXECUTION_PROFILE=linux-container \
  "$IMAGE" npm run evidence
