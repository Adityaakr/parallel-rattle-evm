#!/usr/bin/env bash
set -euo pipefail

# Verify all AnTT formal proofs in `proofs/src/` with zero cache trust.
#
# Usage:
#   ./scripts/verify-proofs.sh [/path/to/anthropics/rattle/antt] [path/to/antt-bin]

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ANTT_DIR="${1:-${ANTT_DIR:-${REPO_ROOT}/../rattle/antt}}"

if [[ ! -d "${ANTT_DIR}/lib" ]]; then
  echo "error: could not find AnTT standard library at '${ANTT_DIR}/lib'" >&2
  echo "usage: $0 /path/to/rattle/antt [path/to/antt-binary]" >&2
  exit 2
fi

if [[ -n "${2:-}" ]]; then
  ANTT_BIN="$2"
elif [[ -x "${ANTT_DIR}/target/release/antt" ]]; then
  ANTT_BIN="${ANTT_DIR}/target/release/antt"
elif [[ -x "${ANTT_DIR}/target/debug/antt" ]]; then
  ANTT_BIN="${ANTT_DIR}/target/debug/antt"
elif command -v antt >/dev/null 2>&1; then
  ANTT_BIN="$(command -v antt)"
else
  echo "error: could not locate 'antt' binary (build with: cargo build -p antt in ${ANTT_DIR})" >&2
  exit 2
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

cp -R "${REPO_ROOT}/proofs/src" "${TMP_DIR}/src"
cat > "${TMP_DIR}/antt-project.json" <<EOF
{
  "name": "parallel_rattle_evm",
  "mounts": {
    "std": "${ANTT_DIR}/lib",
    "native": "${ANTT_DIR}/lib/native"
  },
  "native-extensions": ["nat"]
}
EOF

echo "Checking AnTT proofs with ${ANTT_BIN} (--no-cache)..."
"${ANTT_BIN}" check --no-cache "${TMP_DIR}/src"
