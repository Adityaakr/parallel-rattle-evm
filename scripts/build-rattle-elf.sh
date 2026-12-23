#!/usr/bin/env bash
set -euo pipefail

# EXPERIMENTAL: try to build the small Rattle program in rattle/ into an x86-64
# Linux ELF with Bazel + Rattle. This has not yet been run to completion, so no
# ELF or verification certificate has been published. The Rattle program checks
# one fixed 3-entry change list; it is not an EVM.
#
# Requires an x86-64 Linux host (AVX2) with Bazel/Bazelisk and a bootstrapped
# checkout of https://github.com/anthropics/rattle (upstream notes that building
# the Rattle compiler takes hours and tens of GB of RAM).
#
# Usage:
#   ./scripts/build-rattle-elf.sh [/path/to/anthropics/rattle]

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RATTLE_ROOT="${1:-${RATTLE_ROOT:-${REPO_ROOT}/../rattle}}"
ARCH="$(uname -m)"
OS="$(uname -s)"

if [[ "${OS}" != "Linux" || "${ARCH}" != "x86_64" ]]; then
  echo "error: the Rattle ELF build requires x86_64 Linux (detected ${OS} ${ARCH})." >&2
  echo "Tip: You can still machine-check all 70 AnTT proof declarations on macOS/ARM64 via:" >&2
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

echo "==> Checking Rattle proofs & compiling the x86-64 Linux ELF binary..."
bazel build \
  --override_module="rattle=${RATTLE_ROOT}/rattle" \
  //:parallel_rattle_evm \
  //:parallel_rattle_evm_elf

ELF_PATH="${REPO_ROOT}/rattle/bazel-bin/parallel_rattle_evm_elf"
echo "==> Built ELF binary: ${ELF_PATH}"
file "${ELF_PATH}"
echo "==> Running the x86-64 Linux ELF binary..."
"${ELF_PATH}"
echo "==> Exit code 0: the ELF ran and its self-checks passed."
