#!/usr/bin/env bash
set -euo pipefail

# Verify all AnTT formal proofs in `proofs/src/` with zero cache trust.
#
# Usage:
#   ./scripts/verify-proofs.sh [/path/to/anthropics/rattle/antt] [path/to/antt-bin]
#
# Both paths may be relative to the current directory. The script fails unless the
# checker admits exactly EXPECTED_DECLS declarations (default 70) with none rejected.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ANTT_DIR="${1:-${ANTT_DIR:-${REPO_ROOT}/../rattle/antt}}"

EXPECTED_DECLS="${EXPECTED_DECLS:-70}"

if [[ ! -d "${ANTT_DIR}/lib" ]]; then
  echo "error: could not find AnTT standard library at '${ANTT_DIR}/lib'" >&2
  echo "usage: $0 /path/to/rattle/antt [path/to/antt-binary]" >&2
  exit 2
fi
# The project file below lives in a temporary directory, so a relative path would
# be resolved against that directory instead of the caller's. Make it absolute.
ANTT_DIR="$(cd "${ANTT_DIR}" && pwd)"

if [[ -n "${2:-}" ]]; then
  ANTT_BIN="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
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
OUTPUT_FILE="${TMP_DIR}/antt-output.txt"
set +e
"${ANTT_BIN}" check --no-cache "${TMP_DIR}/src" 2>&1 | tee "${OUTPUT_FILE}"
STATUS="${PIPESTATUS[0]}"
set -e
if [[ "${STATUS}" -ne 0 ]]; then
  echo "error: antt check exited with status ${STATUS}" >&2
  exit "${STATUS}"
fi
if ! grep -Eq "[^0-9]${EXPECTED_DECLS} declaration\(s\) admitted, 0 not" "${OUTPUT_FILE}"; then
  echo "error: expected ${EXPECTED_DECLS} admitted declarations and none rejected (set EXPECTED_DECLS to change)" >&2
  exit 1
fi
echo "OK: ${EXPECTED_DECLS}/${EXPECTED_DECLS} declarations admitted, 0 rejected."
