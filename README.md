# parallel-rattle-evm

**An EIP-7928 parallel Ethereum execution engine with machine-checked AnTT / Rattle proofs that validated parallel execution preserves sequential execution semantics.**

---

## What This Project Proves & Builds

[EIP-7928](https://eips.ethereum.org/EIPS/eip-7928) introduces **Block-Level Access Lists (BALs)** to Ethereum: every block carries a strictly ordered log of all accounts, storage slots, and post-transaction state changes indexed by `block_access_index`. Knowing state transitions upfront lets execution clients reconstruct every transaction's pre-state independently and execute all transactions in a block **in parallel**.

This repository combines:

1. **A runnable, zero-dependency Rust EIP-7928 parallel execution engine** (`src/accesses.rs`, `src/plan.rs`, `src/together.rs`, `src/bal.rs`, `src/evm.rs`) with real multi-threaded execution (`std::thread::scope`), a deterministic stack-based mini-EVM, canonical BAL validation, adversarial tampering tests, and a parallel speedup benchmark.
2. **A complete, machine-checked formal verification suite in AnTT** (`proofs/src/` — the proof assistant powering [Anthropic's Rattle](https://github.com/anthropics/rattle)), verified by `antt check --no-cache` with **57/57 declarations admitted, 0 rejected, 0 holes, and 0 axioms**.
3. **Full Bazel Rattle (`.rt`) workspace** (`rattle/MODULE.bazel`, `rattle/BUILD.bazel`, `rattle/src/*.rt`, `rattle/specs/Lib.antt`, `rattle/proofs/*.antt`) configured to compile and verify a standalone x86-64 Linux ELF binary (`//:parallel_rattle_evm_elf`).

---

## Repository Structure

```
parallel-rattle-evm/
├── src/
│   ├── types.rs          # Address, SlotKey, Word, AccountState, WorldState, Transaction, TxAccessTrace
│   ├── bal.rs            # EIP-7928 BlockAccessList, AccountChanges, SlotChanges, canonical ordering validator
│   ├── accesses.rs       # O(log m) binary-search preceding-change lookup + linear reference spec
│   ├── plan.rs           # Pre-state reconstruction (`TxPreStateView`, `reconstruct_state_before`, `reconstruct_final_state`)
│   ├── evm.rs            # Deterministic mini-EVM (ETH transfers, deploys, SLOAD/SSTORE, arithmetic, jumps, REVERT)
│   ├── together.rs       # Parallel block execution (`std::thread::scope`), strict BAL validation, sequential reference
│   └── main.rs           # End-to-end demo: contested DeFi block, adversarial BAL rejection, multi-thread benchmark
├── tests/
│   └── equivalence_tests.rs  # Exhaustive accesses proof-check, intermediate pre-states, deploy+call deps, BAL attacks
├── proofs/               # Machine-checked AnTT formal verification suite (47 declarations admitted, 0 holes, 0 axioms)
│   ├── antt-project.json
│   └── src/
│       ├── Lib.antt
│       ├── Accesses.antt      # Preceding-lookup soundness, completeness, maximality, and step-update lemma
│       ├── BinarySearch.antt  # O(log n) binary-search `partition_point` == `latest_preceding` equivalence
│       ├── Plan.antt          # Pre-state reconstruction at `0` and inductive step `reconstruct_step`
│       └── Together.antt      # Parallel == Sequential equivalence for every tx outcome, receipt, and final state
├── rattle/               # Rattle (.rt) verified library with `requires`/`ensures` contracts
│   ├── BUILD.bazel
│   └── src/
│       ├── lib.rt
│       ├── accesses.rt
│       ├── plan.rt
│       └── together.rt
└── scripts/
    └── verify-proofs.sh  # One-command zero-cache verification runner for AnTT
```

---

## Machine-Checked Theorems (`proofs/src/`)

Every theorem below is checked directly by AnTT's kernel (`antt check --no-cache`) with **zero holes** and **zero axioms**:

| Module | Theorem | Formal Statement |
|---|---|---|
| `Accesses.antt` | `latest_preceding_none_implies_all_ge` | If `latest_preceding xs t ≡ none` on a strictly sorted change list `xs`, every entry `d ∈ xs` has `t ≤ d.idx`. |
| `Accesses.antt` | `latest_preceding_some_spec` | If `latest_preceding xs t ≡ some r`, then `r.idx < t`, `r ∈ xs`, and for every `d ∈ xs` with `d.idx < t`, `d.idx ≤ r.idx` (**unique latest preceding value**). |
| `Accesses.antt` | `latest_preceding_val_step` | Advancing the query from `t` to `suc t` updates `latest_preceding_val xs (suc t)` by overlaying `change_at xs t`. |
| `BinarySearch.antt` | `bsearch_eq_latest_preceding` | The O(log n) binary search (`bsearch_preceding`, mirroring `src/accesses.rs::latest_preceding_entry`) returns the **exact same `Option (Change V)`** as `latest_preceding` on every strictly sorted list. |
| `Plan.antt` | `reconstruct_zero` | `reconstruct s0 bal 0 ≡ s0`. |
| `Plan.antt` | `reconstruct_step` | For any strictly sorted `BAL`, `reconstruct s0 bal (suc t) ≡ apply_writes (reconstruct s0 bal t) (bal_writes_at bal t)`. |
| `Together.antt` | `par_prestate_eq_seq_state` | Under `ParValidated` (sorted BAL + exact per-tx write validation), `reconstruct s0 bal t ≡ seq_state exec s0 txs t` for every `t ≤ n`. |
| `Together.antt` | `par_outcome_eq_seq_outcome` | For every `t < n`, `par_outcome exec s0 bal txs t ≡ seq_outcome exec s0 txs t` (identical receipts and write sets). |
| `Together.antt` | `par_receipt_eq_seq_receipt` | For every `t < n`, parallel and sequential receipts are equal. |
| `Together.antt` | `par_final_state_eq_seq_final_state` | Executionless final state reconstruction `reconstruct s0 bal n` equals the sequential post-block state `seq_state exec s0 txs n`. |
| `Lifecycle.antt` | `lifecycle_tx_outcome_eq`, `lifecycle_final_state_eq` | Full 3-phase EIP-7928 lifecycle (`0` pre-exec system calls + `1..=n` parallel transactions + `n+1` post-exec withdrawals) produces identical per-tx outcomes and final post-withdrawal state as sequential execution. |

### Verification Output (`antt check --no-cache`)

```text
proofs/src/Accesses.antt:     19 declaration(s) admitted, 0 rejected, 0 with holes
proofs/src/BinarySearch.antt:  8 declaration(s) admitted, 0 rejected, 0 with holes
proofs/src/Lib.antt:           0 declaration(s) admitted, 0 rejected, 0 with holes
proofs/src/Plan.antt:         10 declaration(s) admitted, 0 rejected, 0 with holes
proofs/src/Together.antt:     10 declaration(s) admitted, 0 rejected, 0 with holes
proofs/src/Lifecycle.antt:    10 declaration(s) admitted, 0 rejected, 0 with holes
1 library checked together: 6 module(s), 57 declaration(s) admitted, 0 not, in 0.50 s
```

---

## Quick Start

### 1. Run the Rust Tests & Parallel EVM Demo

Requires only a standard Rust toolchain (zero external crate dependencies):

```bash
cargo test
cargo run --release
```

The demo executes:
1. **Access-list lookup verification**: checks `accesses.rs` binary search against the linear spec.
2. **Contested 8-transaction DeFi/Token block**: real stack-based EVM bytecode with RAW/WAR/WAW storage dependencies and a mid-block `REVERT`, confirming byte-for-byte identical receipts and state roots between sequential and 4-thread parallel execution — plus rejection of a forged BAL.
3. **Multi-thread parallel benchmark**: 200 compute-heavy EVM transactions sharing 16 contested storage slots across 1, 2, 4, and 8 OS threads (~7x speedup on 8 cores with identical state roots).

### 2. Launch the Interactive Web Frontend

Starts a zero-dependency local web workbench with a Parallel Block Lab, adversarial BAL attack tester, `accesses.rs` lookup inspector, live multi-thread benchmark, and one-click AnTT proof checker:

```bash
cargo run --release --bin web -- --port 8792 --antt-dir /path/to/rattle/antt
# Open http://127.0.0.1:8792/
```

### 3. Re-Verify the Machine-Checked AnTT Proofs

Clone [`anthropics/rattle`](https://github.com/anthropics/rattle), build `antt` (`cargo build -p antt` inside `rattle/antt`), and run:

```bash
./scripts/verify-proofs.sh /path/to/rattle/antt
```

### 4. Compile Verified x86-64 Linux ELF Binary (Bazel + Rattle)

On an **x86-64 Linux (AVX2)** host with Bazel/Bazelisk and a bootstrapped checkout of `anthropics/rattle`:

```bash
./scripts/build-rattle-elf.sh /path/to/anthropics/rattle
# Builds and runs rattle/bazel-bin/parallel_rattle_evm_elf (+ .verdict certificate)
```

---

## Roadmap

- [x] EIP-7928 data structures, canonical ordering validator, and BAL builder (`src/bal.rs`)
- [x] Binary-search preceding-change lookup + exhaustive tests (`src/accesses.rs`)
- [x] Pre-state & executionless final-state reconstruction (`src/plan.rs`)
- [x] Multi-threaded parallel block execution + strict read/write BAL validator (`src/together.rs`)
- [x] EIP-7928 RLP/SSZ encoding, SHA-256 SSZ `hash_tree_root`, and Keccak-256 `block_access_list_hash` verification (`src/crypto.rs`, `src/encoding.rs`)
- [x] System call indices (`0` pre-execution EIP-4788/EIP-2935 & `n+1` post-execution EIP-4895 withdrawals) in the Rust engine, CLI demo, web UI, and formal proofs (`src/system_calls.rs`, `proofs/src/Lifecycle.antt`)
- [x] Machine-checked AnTT proofs covering `Accesses`, `BinarySearch`, `Plan`, `Together`, and `Lifecycle` — 57/57 declarations admitted (`proofs/src/`)
- [x] Full Bazel Rattle workspace (`rattle/MODULE.bazel`, `rattle/BUILD.bazel`, `rattle/src/main.rt`, `rattle/specs/`, `rattle/proofs/`, `scripts/build-rattle-elf.sh`) for verified x86-64 Linux ELF builds
- [x] Interactive Excalidraw-style web workbench (`web/index.html`, `src/bin/web.rs`) & GitHub Actions CI (`.github/workflows/ci.yml`)
