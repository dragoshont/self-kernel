#!/usr/bin/env bash
# Safely synchronize the exact reference-kernel source to an authorized Linux host.
# It creates the destination and synchronizes files without installing packages.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

: "${SELF_LINUX_HOST:?Set SELF_LINUX_HOST, for example user@linux-host or an SSH config host}"
: "${SELF_LINUX_DIR:?Set SELF_LINUX_DIR to a dedicated absolute remote project path, for example /home/user/self-kernel-reference}"

DRY_RUN=0

usage() {
  cat <<'EOF'
Usage: scripts/sync-to-linux.sh [--dry-run]

Environment (both required):
  SELF_LINUX_HOST  SSH destination, e.g. user@linux-host or an SSH config host
  SELF_LINUX_DIR   Dedicated absolute remote project path, e.g. /home/user/self-kernel-reference

The remote target must be absolute, must not contain path traversal, and must be
at least two directories below root. Refusing /, /home, /root and top-level
system paths helps keep the destructive --delete scoped to a project directory.
EOF
}

for arg in "$@"; do
  case "$arg" in
    --dry-run)
      DRY_RUN=1
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $arg" >&2
      usage >&2
      exit 2
      ;;
  esac
done

# Safety: only an authorized, non-root home target may be used.
if [[ -z "$SELF_LINUX_HOST" ]]; then
  echo "SELF_LINUX_HOST must not be empty" >&2
  exit 1
fi

case "$SELF_LINUX_DIR" in
  /*) ;;
  *)
    echo "Unsafe target: SELF_LINUX_DIR must be an absolute path" >&2
    exit 1
    ;;
esac

if [[ "$SELF_LINUX_DIR" == "/" || "$SELF_LINUX_DIR" == "/home" || "$SELF_LINUX_DIR" == "/root" ]]; then
  echo "Unsafe target: refusing /, /home, or /root" >&2
  exit 1
fi

component_count="$(printf '%s\n' "${SELF_LINUX_DIR#/}" | tr '/' '\n' | awk 'NF { count += 1 } END { print count + 0 }')"
if (( component_count < 3 )); then
  echo "Unsafe target: SELF_LINUX_DIR must contain at least three path components, e.g. /home/user/project" >&2
  exit 1
fi

if [[ "$SELF_LINUX_DIR" == *..* ]]; then
  echo "Unsafe target: path traversal is not allowed" >&2
  exit 1
fi

# Included source:
#   package.json, package-lock.json, tsconfigs, vitest.config.ts, packages/,
#   scripts/, docs/, README.md, PLAN.md, Dockerfile.linux, .dockerignore,
#   .gitignore
# Excluded:
#   node_modules, all dist, tsbuildinfo, evidence, .demo*, private identity/key/
#   cert state, and SSH keys.
RSYNC_ARGS=(
  -a
  --delete
  --exclude='.git/'
  --exclude='.env'
  --exclude='.env.*'
  --exclude='node_modules/'
  --exclude='dist/'
  --exclude='*.tsbuildinfo'
  --exclude='evidence/'
  --exclude='.demo'
  --exclude='.demo-*'
  --exclude='.demo*/'
  --exclude='.self-kernel-demo-*'
  --exclude='.two-machine/'
  --exclude='*.db'
  --exclude='*.db-*'
  --exclude='*.sqlite*'
  --exclude='identity/'
  --exclude='private/'
  --exclude='private-*'
  --exclude='*.pem'
  --exclude='*.key'
  --exclude='*.crt'
  --exclude='*.cer'
  --exclude='*.cert'
  --exclude='*.p12'
  --exclude='*.pfx'
  --exclude='*.jks'
  --exclude='*.keystore'
  --exclude='.ssh/'
  --exclude='id_rsa*'
  --exclude='id_ed25519*'
  --exclude='id_ecdsa*'
  --exclude='id_dsa*'
  --exclude='*.ppk'
  --exclude='known_hosts'
  --exclude='authorized_keys'
  --exclude='.DS_Store'
)

RSYNC_CMD=(rsync "${RSYNC_ARGS[@]}")
if (( DRY_RUN )); then
  RSYNC_CMD+=(--dry-run --itemize-changes)
fi
RSYNC_CMD+=("$ROOT/" "$SELF_LINUX_HOST:$SELF_LINUX_DIR/")

printf 'Source: %s\n' "$ROOT"
printf 'Target: %s:%s\n' "$SELF_LINUX_HOST" "$SELF_LINUX_DIR"
printf 'Mode:   %s\n' "$([[ $DRY_RUN -eq 1 ]] && echo 'dry-run' || echo 'sync')"
printf 'Command:'
printf ' %q' "${RSYNC_CMD[@]}"
printf '\n'

if (( DRY_RUN )); then
  "${RSYNC_CMD[@]}"
  echo "Dry run complete; no files were changed."
else
  # Create the remote target first, then let rsync delete only inside it.
  remote_dir_q="$(printf '%q' "$SELF_LINUX_DIR")"
  ssh "$SELF_LINUX_HOST" "mkdir -p $remote_dir_q"
  "${RSYNC_CMD[@]}"
  remote_count="$(ssh "$SELF_LINUX_HOST" "find $remote_dir_q -type f | wc -l")"
  printf 'Remote target file count: %s\n' "$remote_count"
fi
