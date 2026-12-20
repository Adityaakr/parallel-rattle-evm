#!/usr/bin/env bash
set -euo pipefail

# Build and verify the standalone x86-64 Linux ELF binary using Bazel + Rattle.
#
# Requires an x86-64 Linux host (AVX2) with Bazel/Bazelisk and a bootstrapped
# checkout of https://github.com/anthropics/rattle.
#
# Usage:
#   ./scripts/build-rattle-elf.sh [/path/to/anthropics/rattle]

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RATTLE_ROOT="${1:-${RATTLE_ROOT:-${REPO_ROOT}/../rattle}}"
ARCH="$(uname -m)"
OS="$(uname -s)"

if [[ "${OS}" != "Linux" || "${ARCH}" != "x86_64" ]]; then
  echo "error: Rattle verified ELF compilation requires x86_64 Linux (detected ${OS} ${ARCH})." >&2
  echo "Tip: You can still machine-check all 57 AnTT formal proofs on macOS/ARM64 via:" >&2
  echo "  ./scripts/verify-proofs.sh ${RATTLE_ROOT}/antt" >&2
  exit 2
fi

if ! command -v bazel >/dev/null 2>&1; then
  echo "error: bazel (or bazelisk) not found on PATH." >&2
  exit 2
fi

if [[ ! -f "${RATTLE_ROOT}/rattle/MODULE.bazel" ]]; then
  echo "error: could not find Rattle workspace at '${RATTLE_ROOT}/rattle/MODULE.bazel'" >&2
  echo "usage: $0 /path/to/anthropics/rattle" >&2
  exit 2
fi

cd "${REPO_ROOT}/rattle"

echo "==> Checking Rattle proofs & compiling verified x86-64 Linux ELF binary..."
bazel build \
  --override_module="rattle=${RATTLE_ROOT}/rattle" \
  //:parallel_rattle_evm \
  //:parallel_rattle_evm_elf

ELF_PATH="${REPO_ROOT}/rattle/bazel-bin/parallel_rattle_evm_elf"
echo "==> Built verified ELF binary: ${ELF_PATH}"
file "${ELF_PATH}"
echo "==> Running verified x86-64 Linux ELF binary..."
"${ELF_PATH}"
echo "==> Exit code 0: verified x86-64 ELF execution succeeded!"
