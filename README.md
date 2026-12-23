# parallel-rattle-evm

> **A machine-checked proof of the EIP-7928 parallel-validation method, with a prototype EVM that runs it.**
>
> Given a block and its EIP-7928 Block-Level Access List (BAL), every transaction can run on its own thread against a pre-state rebuilt from the BAL. This repository proves in **AnTT** (the proof checker from [anthropics/rattle](https://github.com/anthropics/rattle)) that, for **any** deterministic transaction executor, a block whose BAL passes the validator gives exactly the same result in parallel as in sequence. It also contains a small Rust engine that does this for real on worker threads, with a prototype EVM.

[![AnTT Proofs](https://img.shields.io/badge/AnTT%20proofs-70%2F70%20admitted%20(0%20holes%2C%200%20axioms)-10b981?style=flat-square)](#machine-checked-proofs-7070-admitted)
[![Official state tests](https://img.shields.io/badge/official%20Cancun%20state%20tests-47.7%25%20of%20vendored%20subset-f59e0b?style=flat-square)](#testing-against-the-official-ethereum-tests)
[![Rust](https://img.shields.io/badge/Rust-zero%20external%20dependencies-3b82f6?style=flat-square)](#quick-start)
[![Licence](https://img.shields.io/badge/licence-MIT%20OR%20Apache--2.0-7c3aed?style=flat-square)](#licence)

---

## Status at a glance

| Claim | Status |
|---|---|
| The validation method is proved: parallel ≡ sequential for any deterministic executor and any BAL that passes the checks | **Yes.** 70/70 AnTT declarations admitted, 0 holes, 0 axioms, re-checked in CI with `--no-cache` |
| Transactions really run in parallel on OS threads, and forged BALs are rejected | **Yes.** Every attack in the [attack matrix](#adversarial-attack-matrix) is tested. In an independent review (December 2026), all 139 single-change forgeries tried were rejected with the header check turned off |
| State root matches Ethereum's Merkle Patricia Trie | **Yes.** Official trie vectors pass, and the state root is what the official state tests compare |
| Receipts root matches Ethereum's | **Yes, for legacy receipts.** Includes the logs bloom; checked against go-ethereum's published `t8n` example |
| The proofs cover this Rust code or its EVM | **No.** The EVM is an arbitrary function in the proofs, and the Rust code is linked to the proof by hand-written correspondence only |
| A complete, consensus-correct EVM | **No.** This is a prototype. It passes 47.7% of the vendored official state tests and 42.1% of the full Cancun suite. See [known limits](#known-limits) |
| A verified x86-64 ELF built with Rattle | **Not demonstrated.** The Rattle sources and build script exist; the build has never been run to completion and no certificate is published |
| Large parallel speed-ups on real blocks | **No.** A median of about 2.8x on 8 threads (range 1.9x to 3.9x) on a deliberately compute-heavy demo workload, and none on blocks of plain transfers. See [benchmarks](#benchmarks) |

---

## Table of Contents

1. [Why This Exists](#why-this-exists)
2. [What Is Different Here](#what-is-different-here)
3. [Architecture Diagram](#architecture-diagram)
4. [Is `O(log m)` Enough? Lookup Complexity & `O(1)` Trade-Offs](#is-olog-m-enough-lookup-complexity--o1-trade-offs)
5. [Sequential vs. Optimistic Parallel vs. EIP-7928 + Proof](#sequential-vs-optimistic-parallel-vs-eip-7928--proof)
6. [Plain Rust vs. Rattle + AnTT](#plain-rust-vs-rattle--antt)
7. [EIP-7928 Block-Level Access Lists End-to-End](#eip-7928-block-level-access-lists-end-to-end)
8. [How a Forged BAL Is Caught](#how-a-forged-bal-is-caught)
9. [Machine-Checked Proofs (70/70 Admitted)](#machine-checked-proofs-7070-admitted)
10. [Experimental: Rattle → x86-64 ELF](#experimental-rattle--x86-64-elf)
11. [Adversarial Attack Matrix](#adversarial-attack-matrix)
12. [Testing Against the Official Ethereum Tests](#testing-against-the-official-ethereum-tests)
13. [Benchmarks](#benchmarks)
14. [Known Limits](#known-limits)
15. [Repository Structure](#repository-structure)
16. [Quick Start](#quick-start)
17. [Security](#security)
18. [Licence](#licence)

---

## Why This Exists

Ethereum clients have historically executed a block's transactions one after another: transaction `t` cannot start until `t - 1` finishes, because nobody knows in advance which accounts or storage slots earlier transactions will change.

**[EIP-7928](https://eips.ethereum.org/EIPS/eip-7928) (Block-Level Access Lists)** removes that unknown. Every block commits in its header (`block_access_list_hash = keccak256(rlp.encode(bal))`) to an ordered record of every account and storage slot touched and every post-step value written, across the whole block:

- **`block_access_index = 0`**: pre-execution system calls (EIP-4788 beacon block roots, EIP-2935 block-hash history)
- **`block_access_index = 1 .. n`**: transactions `1` to `n`
- **`block_access_index = n + 1`**: post-execution system calls (EIP-4895 validator withdrawals)

With a BAL, a client can rebuild the exact pre-state before **every** phase independently (`plan.rs` + `accesses.rs`), run the phases **concurrently** (`together.rs`), check every read and write against the BAL, and assemble the final state. Production clients are adopting this: Reth merged BAL-based parallel execution in April 2026, and EIP-7928 is part of the Glamsterdam upgrade.

**The question this repository answers:** if the validator accepts a block, can the parallel result ever differ from the sequential one, for any block, any bytecode, any dependency pattern and any malicious builder? Unit tests only check examples, so this repository states the validation method in **AnTT** and machine-checks the proof that the answer is no, for any deterministic executor.

---

## What Is Different Here

![What parallel-rattle-evm has that standard engines don't](docs/diagrams/why-different.svg)

The distinctive part is the machine-checked proof of the validation method. The engine around it is a small, readable prototype, not a competitor to production clients on speed, completeness or correctness.

---

## Architecture Diagram

![EIP-7928 3-phase parallel execution pipeline](docs/diagrams/eip7928-architecture.svg)

---

## Is `O(log m)` Enough? Lookup Complexity & `O(1)` Trade-Offs

A natural engineering question: **is the `O(log m)` binary search in `accesses.rs` fast enough, or should it be `O(1)`?**

Note what **`m`** is: not the number of transactions in the block (`N`), but the number of times *one specific storage slot* was written in that block.

![Preceding-lookup complexity spectrum](docs/diagrams/lookup-complexity.svg)

### Rough comparison

The check counts are worst cases (amortized for the cursor); the nanosecond figures are order-of-magnitude estimates for an L1-resident search, not measurements.

| Slot contention in block | `O(m)` linear scan | `O(log m)` binary search (`latest_preceding_entry`) | `O(1)` amortized cursor (`PrecedingCursor`) | `O(1)` dense prefix array |
|---|---:|---:|---:|---:|
| **Typical slot** (`m = 1`) | 1 check | **1 check** (~2 ns) | **1 check** | 1 load (wastes `O(N)` RAM) |
| **Moderate ERC-20 slot** (`m = 8`) | up to 8 checks | **4 checks** (~7 ns) | **~1 check amort.** | 1 load (wastes `O(N)` RAM) |
| **Hot AMM slot** (`m = 50`) | up to 50 checks | **6 checks** (~15 ns) | **~1 check amort.** | 1 load |
| **Extreme spam slot** (`m = 500`) | up to 500 checks | **9 checks** (~25 ns) | **~1 check amort.** | 1 load |
| **Preprocessing before workers start** | `O(1)` | **`O(1)`** | **`O(1)`** | `O(K · N)` serial stall |
| **Extra memory** | `O(1)` | **`O(1)`** | **`O(1)`** | `O(K · N)` |

### Why both `O(log m)` and `O(1)` amortized

1. **`O(log m)` (`accesses::latest_preceding_entry`, modelled in [`BinarySearch.antt`](proofs/src/BinarySearch.antt))** suits random-access parallel workers:
   - Without preprocessing, predecessor search over a sorted slice of length `m` has an `Ω(log m)` lower bound in the comparison model.
   - Workers start immediately, and a search of a few steps is small next to an `SLOAD`.
2. **`O(1)` amortized (`accesses::PrecedingCursor`)** suits sequential or batch planners:
   - Walking transactions in ascending order, [`PrecedingCursor::next_preceding`](src/accesses.rs) advances one pointer monotonically, `O(m + q)` in total.
   - Tested exhaustively against `latest_preceding_entry` and the linear `latest_preceding_spec` in [`tests/equivalence_tests.rs`](tests/equivalence_tests.rs).

---

## Sequential vs. Optimistic Parallel vs. EIP-7928 + Proof

```mermaid
flowchart TD
    subgraph Normal["1. Sequential execution"]
        direction LR
        S0["S₀"] --> T1["Tx 1"] --> T2["Tx 2"] --> T3["Tx 3"] --> T4["Tx 4"] --> SN["Final State Sₙ"]
    end

    subgraph Optimistic["2. Optimistic Parallel (Block-STM / Speculative)"]
        direction LR
        O0["S₀"] --> P1["Speculative Tx 1..N"] --> C1{"Conflict?"}
        C1 -- "Yes (RAW/WAW)" --> R1["Abort & Re-execute"] --> P1
        C1 -- "No" --> ON["Commit Sₙ"]
    end

    subgraph Verified["3. parallel-rattle-evm (EIP-7928 + AnTT proof of the method)"]
        direction LR
        V0["S₀ + BAL (hash-checked)"] --> PL["plan.rs + accesses.rs<br/>O(log m) pre-state"]
        PL --> W0["Index 0: SysCalls"]
        PL --> W1["Tx 1..N (no rollbacks)"]
        PL --> WN["Index n+1: Withdrawals"]
        W0 --> VAL["together.rs validator<br/>(method proved in AnTT: 70/70)"]
        W1 --> VAL
        WN --> VAL
        VAL --> VN["Final state<br/>(≡ sequential, if accepted)"]
    end
```

### Comparison

| Dimension | Sequential execution | Optimistic parallel (Block-STM) | `parallel-rattle-evm` (EIP-7928) |
|---|---|---|---|
| **Execution model** | One transaction at a time | Speculative concurrent execution + conflict detection + re-execution | Pre-state rebuilt from the BAL (`plan.rs`) + parallel execution with no rollbacks (`together.rs`) |
| **Contested hot slots** | No parallelism | Aborts and re-execution on hot slots | Every transaction reads its pre-state from the BAL, so contested slots do not serialise execution |
| **System calls (`0` and `n+1`)** | Before and after the transaction loop | Barriers at block start and end | Run concurrently with transactions `1..=n` via `TxPreStateView` |
| **State footprint** | Discovered during execution | Speculative prefetching | Declared up front in the BAL (`storage_reads`, `storage_changes`) |
| **Final state** | Execute every transaction | Commit every transaction in order | Assembled from the BAL after validation: `reconstruct_final_state(S₀, BAL, n+1)` |
| **Correctness assurance** | Unit tests, fuzzers, Hive | Unit tests, concurrency stress tests | Machine-checked proof of the **validation method**; the EVM itself is only tested (see [official tests](#testing-against-the-official-ethereum-tests)) |

Production clients (Geth, Besu, Reth and others) are implementing EIP-7928 parallel execution themselves, with measured gains on real workloads; this repository's contribution is the proof, not the engine.

---

## Plain Rust vs. Rattle + AnTT

Why also write the core in **Rattle**? Rattle is a Rust-like language whose compiler checks `requires`/`ensures` contracts with AnTT and is designed to prove that its x86-64 output preserves the program's meaning. The Rattle files here (`rattle/`) mirror the Rust lookup and validation code. **They have not yet been compiled or checked**: see [Experimental: Rattle → x86-64 ELF](#experimental-rattle--x86-64-elf). The right-hand column describes what Rattle is designed to give, not something this repository has demonstrated.

| Aspect | Plain Rust (`src/*.rs`) | Rattle + AnTT (`rattle/`, not yet built) |
|---|---|---|
| **Correctness guarantee** | Tested on specific inputs | Contracts checked for *all* inputs |
| **Array bounds** | Runtime bounds checks on `changes[mid]` and `changes[lo - 1]` | `requires` and loop invariants prove `mid < len` and `lo - 1 < len` (`#![never_panics]`, `#[total]`) |
| **Termination** | Not checked | Termination measure `hi - lo` checked by AnTT |
| **Loop invariants** | Comments | Machine-checked terms (`PartitionSpec` in `BinarySearch.antt`, `Invariants.antt`) |
| **Compiler backend** | LLVM, unverified | Rattle's backend is designed to prove the emitted x86-64 code preserves MIR semantics |
| **Platforms** | macOS, Linux, Windows | AnTT checker: macOS ARM64 and Linux; Rattle ELF backend: x86-64 Linux only |

### Side by side: the binary search

<table>
<tr>
<th>Rust (<code>src/accesses.rs</code>)</th>
<th>Rattle (<code>rattle/src/accesses.rt</code>, not yet compiled)</th>
</tr>
<tr>
<td>

```rust
pub fn latest_preceding_entry<V>(
    changes: &[IndexedChange<V>],
    tx_index: BlockAccessIndex,
) -> Option<&IndexedChange<V>> {
    // Only checked in debug builds
    debug_assert!(is_strictly_sorted(changes));

    let mut lo: usize = 0;
    let mut hi: usize = changes.len();

    // The invariant is only a comment
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if changes[mid].index < tx_index {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }

    if lo == 0 { None } else { Some(&changes[lo - 1]) }
}
```

</td>
<td>

```rust
#[total]
pub fn latest_preceding(
    changes: &[IndexedChange],
    tx_index: u64,
) -> Option<IndexedChange>
    // The caller must prove sortedness
    requires sorted { specs.StrictlySorted changes.now }
    // The compiler must prove output == linear spec
    ensures matches_spec {
        result ≡ specs.latest_preceding changes.now tx_index
    }
{
    let mut lo: usize = 0;
    let mut hi: usize = changes.len();
    'bsearch: while lo < hi {
        let mid: usize = lo + (hi - lo) / 2;
        if changes[mid].index < tx_index {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if lo == 0 { None } else { Some(changes[lo - 1]) }
}
```

</td>
</tr>
</table>

---

## EIP-7928 Block-Level Access Lists End-to-End

### 1. Canonical ordering and data structures (`src/bal.rs`)

A `BlockAccessList` is strictly ordered at every level, so lookups are `O(log m)` and encodings are canonical:

- **`BlockAccessList`**: `Vec<AccountChanges>`, strictly ascending by 20-byte `address`.
- **`AccountChanges`**:
  - `storage_changes`: `Vec<SlotChanges>`, strictly ascending by 32-byte `slot`; each slot's `changes` strictly ascending by `block_access_index`.
  - `storage_reads`: `Vec<SlotKey>`, strictly ascending, disjoint from modified slots.
  - `balance_changes`, `nonce_changes`, `code_changes`: strictly ascending by `block_access_index`.

### 2. Encodings and commitments (`src/crypto.rs`, `src/encoding.rs`, `src/mpt.rs`)

- **RLP + Keccak-256 (`block_access_list_hash`)**: `encode_bal_rlp` / `decode_bal_rlp` round-trip canonical RLP; the decoder rejects non-canonical lengths, leading zeros and trailing bytes. `block_access_list_hash(&bal) = keccak256(encode_bal_rlp(&bal))`. The empty BAL hashes to the EIP-7928 vector:
  ```text
  rlp.encode([]) = [0xc0]
  keccak256([0xc0]) = 0x1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347
  ```
- **SSZ + SHA-256 `hash_tree_root`**: `encode_bal_ssz` and `bal_ssz_hash_tree_root` (32-byte chunking, `mix_in_length`).
- **Merkle Patricia Trie**: Yellow Paper state root (official trie vectors pass) and legacy receipts root `rlp([status, cumulative_gas, logs_bloom, logs])`.

### 3. The 3-phase block lifecycle (`src/system_calls.rs`, `src/together.rs`)

| `block_access_index` | Phase | Implemented |
|---|---|---|
| **`0`** | Pre-execution system calls | **EIP-4788** beacon block root (`0x000F3df6...ac02`) ring buffer + **EIP-2935** parent block hash (`0x0000F908...2935`) ring buffer, as direct storage writes |
| **`1 .. n`** | Parallel transactions | Prototype EVM (ETH transfers, contract-creation transactions, `SLOAD`, `SSTORE`, calls, logs, arithmetic, jumps, `RETURN`, `REVERT`, EIP-1559-style fees and coinbase tips) on `std::thread::scope` workers |
| **`n + 1`** | Post-execution system calls | **EIP-4895** withdrawals (`amount_gwei * 10^9` wei credited after the transactions). EIP-7002 and EIP-7251 requests are not implemented |
| **final** | Final state | `reconstruct_final_state(S₀, bal, n + 1)` overlays the latest change across `0..=n+1` |

---

## How a Forged BAL Is Caught

A common question about EIP-7928: *if Tx #5 reads slot X from the BAL (written by Tx #2) and runs at the same time as Tx #2, what if a malicious builder forged Tx #2's value in the BAL?*

```mermaid
sequenceDiagram
    autonumber
    participant Builder as Malicious Block Builder
    participant Header as Header Check (Keccak-256)
    participant W2 as Worker A (Tx #2)
    participant W5 as Worker B (Tx #5)
    participant Val as together.rs Validator

    Builder->>Header: Sends forged BAL (claims Tx #2 writes Slot X = 999 instead of 600)
    alt Header hash mismatch (honest header)
        Header-->>Val: REJECT immediately: BalHashMismatch
    else Attacker also forged header hash
        par Concurrent Execution
            W2->>W2: Rebuilds S_pre(2) from S₀ + BAL[<2]<br/>Executes Tx #2 → actual write: Slot X = 600
        and
            W5->>W5: Rebuilds S_pre(5) using forged BAL[2]=999<br/>Executes Tx #5 concurrently
        end
        W2->>Val: Trace(2): wrote Slot X = 600
        W5->>Val: Trace(5): reads/writes
        Val->>Val: Compare Trace(2) vs BAL[2] (600 ≠ 999)
        Val-->>Builder: REJECT: MissingOrMismatchedWrite at tx #2
    end
```

The argument, by induction on `t = 0, 1, ..., n + 1`: if the BAL differs from true sequential execution anywhere, take the **smallest** index `k` where it does. Every entry before `k` is true, so `plan.rs` rebuilds the true sequential pre-state for `k`, step `k` produces its true writes, and the validator sees them disagree with the BAL at `k`.

For the **method**, `Together.antt` and `Validation.antt` machine-check this argument: no BAL that passes the checks can make the parallel result differ. For **this program**, the guarantee rests on the Rust code matching the proved model, which is checked by tests, not by proof.

---

## Machine-Checked Proofs (`70/70` Admitted)

![Machine-checked AnTT proof chain](docs/diagrams/antt-proof-chain.svg)

Every declaration below is checked by AnTT's kernel (`antt check --no-cache`) with **zero holes** and **zero axioms**. CI re-checks all 70 on every pull request and every push to `main`, with a pinned checker version.

| Module | Decls | Key theorems | What it establishes |
|---|---:|---|---|
| [`Accesses.antt`](proofs/src/Accesses.antt) | 19 | `latest_preceding_none_implies_all_ge`, `latest_preceding_some_spec`, `latest_preceding_val_step` | Soundness, completeness and maximality of the latest change `< t`, and the `t → suc t` step law, on strictly sorted lists. |
| [`BinarySearch.antt`](proofs/src/BinarySearch.antt) | 8 | `sorted_index_mono`, `bsearch_loop_spec`, `bsearch_eq_latest_preceding` | A binary search, written in AnTT to mirror `src/accesses.rs`, returns the same `Option (Change V)` as `latest_preceding`. |
| [`Plan.antt`](proofs/src/Plan.antt) | 10 | `reconstruct_zero`, `reconstruct_step` | `reconstruct s0 bal 0 ≡ s0` and `reconstruct s0 bal (suc t) ≡ apply_writes (reconstruct s0 bal t) (bal_writes_at bal t)`. |
| [`Together.antt`](proofs/src/Together.antt) | 10 | `par_prestate_eq_seq_state`, `par_outcome_eq_seq_outcome`, `par_receipt_eq_seq_receipt`, `par_final_state_eq_seq_final_state` | For **any** deterministic `ExecFn`, validated parallel execution gives the same pre-states, outcomes, receipts and final state as sequential execution. |
| [`Lifecycle.antt`](proofs/src/Lifecycle.antt) | 10 | `lifecycle_tx_outcome_eq`, `lifecycle_final_state_eq` | Extends the equivalence to the 3-phase timeline (`0`, `1..=n`, `n+1`). |
| [`Validation.antt`](proofs/src/Validation.antt) | 13 | `check_strictly_sorted_sound`, `check_slot_write_sound`, `validator_sound`, `executable_validation_implies_equivalence` | A boolean validator (sortedness + per-slot write checks over `0..n`) implies the validation condition, and hence the equivalence. |

### What is and is not proved

- **Proved:** the method. For any deterministic executor, if every write matches the BAL and the lists are sorted, parallel and sequential execution agree.
- **Not proved:** the EVM (it appears only as an arbitrary `ExecFn`, so a wrong EVM satisfies the theorem just as well); this Rust code (the binary search and validator are re-written by hand in AnTT, and the link to `src/*.rs` is by comments and tests); hashing, RLP, tries, gas rules, read checks and threading.
- **What the check trusts:** AnTT's kernel, plus its `nat` native extension (natural numbers computed by native code), which the project file turns on.
- **The checker is young.** AnTT's own documentation describes its kernels as new and recommends re-checking important results with its second, proved kernel, which runs on Linux only. That second check has not been done yet.

### `antt check --no-cache` output

```text
proofs/src/Accesses.antt:     19 declaration(s) admitted, 0 rejected, 0 with holes
proofs/src/BinarySearch.antt:  8 declaration(s) admitted, 0 rejected, 0 with holes
proofs/src/Lib.antt:           0 declaration(s) admitted, 0 rejected, 0 with holes
proofs/src/Plan.antt:         10 declaration(s) admitted, 0 rejected, 0 with holes
proofs/src/Together.antt:     10 declaration(s) admitted, 0 rejected, 0 with holes
proofs/src/Lifecycle.antt:    10 declaration(s) admitted, 0 rejected, 0 with holes
proofs/src/Validation.antt:   13 declaration(s) admitted, 0 rejected, 0 with holes
1 library checked together: 7 module(s), 70 declaration(s) admitted, 0 not, in 2.05 s
OK: 70/70 declarations admitted, 0 rejected.
```

(Output of `./scripts/verify-proofs.sh`, with the temporary directory paths shortened.)

---

## Experimental: Rattle → x86-64 ELF

```mermaid
flowchart LR
    RT["Rattle source<br/>rattle/src/{accesses,plan,together,main}.rt<br/>(requires / ensures contracts)"] --> MIR["Rattle MIR +<br/>proof obligations"]
    SPECS["AnTT specs & invariants<br/>rattle/specs/Lib.antt<br/>rattle/proofs/{Invariants,Lib}.antt"] --> ANTT["AnTT kernel"]
    MIR --> ANTT
    ANTT -- "if all obligations are discharged" --> BACK["Rattle backend<br/>(x86-64 Linux model)"]
    BACK --> ELF["parallel_rattle_evm_elf<br/>+ .verdict certificate"]
```

This is the **intended** pipeline. It has **not been run**: building the Rattle compiler needs an x86-64 Linux host and, per upstream, several hours and tens of GB of RAM. So the `.rt` files have never been compiled, their contracts never checked, and no ELF or certificate exists. The Rattle program itself (`rattle/src/main.rt`) checks one fixed 3-entry change list; it is not an EVM. `scripts/build-rattle-elf.sh` and the manual-only CI job are there for whoever runs it first.

---

## Adversarial Attack Matrix

Every attack below has an automated test in [`tests/equivalence_tests.rs`](tests/equivalence_tests.rs) or [`tests/execution_spec_tests.rs`](tests/execution_spec_tests.rs). The web demo lets you trigger six of them: a flipped value under the honest header, a forged storage value, a forged withdrawal, a phantom write, unsorted accounts and a dropped account.

| Attack | Caught by | Error |
|---|---|---|
| Flip one value in the BAL while keeping the honest header | `encoding::verify_bal_hash` (Keccak-256) | `ParallelValidationError::BalHashMismatch` |
| Forge a storage post-value (even with the header check bypassed) | `together::validate_indexed_traces_against_bal` | `ParallelValidationError::MissingOrMismatchedWrite` |
| Forge a withdrawal at `index = n + 1` | `together::validate_indexed_traces_against_bal` | `ParallelValidationError::MissingOrMismatchedWrite` |
| Inject a phantom write no transaction produced | Write-completeness sweep in `together.rs` | `ParallelValidationError::PhantomBalWrite` |
| Omit an account or a read-only storage slot | Read-completeness check in `together.rs` | `ParallelValidationError::UndeclaredAccountRead` / `UndeclaredStorageRead` |
| Unsorted accounts, duplicate slots, non-ascending indices | `bal::BlockAccessList::validate_ordering` | `ParallelValidationError::InvalidBalOrdering` |

---

## Testing Against the Official Ethereum Tests

[`tests/official_state_tests.rs`](tests/official_state_tests.rs) runs the **official Ethereum state tests** (Cancun fork) against the prototype EVM. For each case it executes the transaction and compares the resulting **state root** and **logs hash** with the expected values. A subset of [`ethereum/legacytests`](https://github.com/ethereum/legacytests) is vendored, unmodified, under [`tests/fixtures/legacytests/`](tests/fixtures/legacytests/) (MIT licence, source commit recorded there). The subset mixes areas the engine handles well with areas it does not, so the rate is not cherry-picked.

**Vendored subset: 1,008 of 2,111 cases pass (47.7%).** 54 cases use transaction types the engine does not model (blob or access-list transactions) and are skipped. No case panics.

| Group | Cases run | Pass | Rate |
|---|---:|---:|---:|
| `VMTests/vmArithmeticTest` | 219 | 219 | 100% |
| `VMTests/vmBitwiseLogicOperation` | 57 | 57 | 100% |
| `VMTests/vmIOandFlowOperations` | 170 | 163 | 95.9% |
| `VMTests/vmLogTest` | 46 | 46 | 100% |
| `VMTests/vmTests` | 136 | 122 | 89.7% |
| `stExample` | 34 | 33 | 97.1% |
| `stChainId`, `stSLoadTest` | 3 | 3 | 100% |
| `stShift` | 42 | 27 | 64.3% |
| `stRevertTest` | 271 | 126 | 46.5% |
| `stSelfBalance` | 42 | 18 | 42.9% |
| `stTransactionTest` | 211 | 64 | 30.3% |
| `stSStoreTest` | 475 | 86 | 18.1% |
| `stReturnDataTest` | 273 | 34 | 12.5% |
| `stCallCodes` | 86 | 10 | 11.6% |
| `stLogTests` | 46 | 0 | 0% |

**Full Cancun `GeneralStateTests` suite: 5,688 of 13,499 cases pass (42.1%)**, with 1,949 cases skipped as not modelled, `stTimeConsuming` and `VMTests/vmPerformance` left out, and no panics. Measured 24 December 2026 at `ethereum/legacytests` commit `1f581b8`. To reproduce:

```bash
git clone --filter=blob:none --sparse https://github.com/ethereum/legacytests.git ../legacytests
git -C ../legacytests checkout 1f581b8ccdc4c63acf5f2c5c1b155c690c32a8eb
git -C ../legacytests sparse-checkout set --no-cone '/Cancun/GeneralStateTests/' \
  '!/Cancun/GeneralStateTests/stTimeConsuming/' '!/Cancun/GeneralStateTests/VMTests/vmPerformance/'
OFFICIAL_TESTS_DIR=../legacytests/Cancun/GeneralStateTests \
  cargo test --release --test official_state_tests -- --nocapture
```

The test fails if any case panics or if the subset's pass count drops below its recorded floor. Most failures are wrong gas (call value costs, refunds, new-account costs) and missing opcodes or precompiles; see [known limits](#known-limits).

### Other tests

- **`tests/regression_tests.rs`**: one test per bug fixed in the December 2026 review (zero-length memory crash, RLP length overflow, receipts bloom against go-ethereum vectors, reverted sub-calls, memory work done before gas is charged, call-depth stack use, nonce overflow, a random-input fuzz of the RLP decoder).
- **`tests/equivalence_tests.rs`** and **`tests/execution_spec_tests.rs`**: hash vectors, official trie vectors, canonical RLP/SSZ, the binary search against its linear spec, the 3-phase lifecycle, every BAL attack, and a 100-block differential test of sequential against parallel execution. That differential test uses a fixed seed and the same EVM on both sides, so it checks the parallel machinery, not the EVM.

---

## Benchmarks

Run with `cargo run --release` (section `[3/3]`): 200 compute-heavy transactions contending on 16 storage slots. Each mode is timed as the median of 7 runs after a warm-up, and every run produces the same state root (`0xaf876049…62416650`).

Measured 24 December 2026 on an Apple M5 (10 cores, 24 GB), Rust 1.97.0, while the machine was busy with other work (load average 7 to 12), so the spread is wide. Ten runs of the command:

| Threads | Speed-up over sequential, median of 10 runs | Range over the 10 runs |
|---:|---:|---:|
| 1 (sequential, 15 to 41 ms) | 1.00x | |
| 2 | 1.60x | 1.31x to 2.02x |
| 4 | 2.47x | 1.64x to 2.96x |
| 8 | 2.82x | 1.92x to 3.89x |

These numbers depend on the machine and its load. They include single-threaded work (state root, BAL encoding and hashing) that does not get faster with more threads. On ordinary blocks there is no gain: a December 2026 review measured 0.99x to 1.03x on 8 threads for 1,400 ETH transfers and for 500 token transfers, because execution takes only a few milliseconds and rebuilding the state root from every account dominates. Earlier versions of this README showed 7.33x; that figure was not reproducible.

The web demo's **Benchmark** tab runs the same kind of workload on your machine.

---

## Known Limits

The EVM is a prototype written to exercise the parallel-validation pipeline. Do not use it for real blocks.

- **Missing opcodes:** `EXTCODECOPY`, `BLOCKHASH`, `PREVRANDAO`, `BLOBHASH`, `BLOBBASEFEE`, `MCOPY`, `CREATE`, `CALLCODE`, `CREATE2`, `SELFDESTRUCT` (and `CLZ`). Contracts cannot deploy contracts; only contract-creation transactions can.
- **No precompiles.** Calls to precompile addresses act like calls to empty accounts.
- **Gas is wrong in several places:** no refunds (EIP-3529), no value-transfer or new-account call costs, simplified `SSTORE` pricing (EIP-2200/2929 net metering), no EIP-7623 calldata floor, warm sets not reverted on a failed call, and a memory cap of 4 MiB per call frame.
- **Call depth stops at 64**, not 1,024.
- **No signature checks:** the sender is taken as given.
- **Legacy transactions only.** EIP-1559 fees are approximated by a single effective gas price; access-list and blob transactions are not modelled. A transaction's gas limit is not checked against the block's remaining gas before execution, only the cumulative gas after.
- **EIP-7928 details not followed:** the fee recipient is not listed when the tip is zero; a storage write that runs out of gas before the access is still listed; the BAL size limit (`gas_limit / 2000` items) is not enforced; EIP-7002 and EIP-7251 end-of-block requests are missing. Each of these would give a different BAL hash from other clients.
- **Performance:** the state root is rebuilt from every account each block, and BAL encoding and hashing are single-threaded. Contract code is not cached: `EXTCODEHASH` copies and hashes the target's whole code each time, `EXTCODESIZE` copies it, and the `CALL` family copies it and scans it for jump destinations, all for 100 gas once the account is warm. A block that repeats these against a large contract is slow for its gas.
- **Proof scope:** see [what is and is not proved](#what-is-and-is-not-proved). The Rattle build is [not demonstrated](#experimental-rattle--x86-64-elf).

### Possible next steps

Swap in [`revm`](https://github.com/bluealloy/revm) or complete the missing opcodes, precompiles and gas rules; follow the EIP-7928 details above; update the state root incrementally and hash in parallel; run the Rattle build once on x86-64 Linux and publish the certificate; re-check the proofs with AnTT's second kernel on Linux.

---

## Repository Structure

```text
parallel-rattle-evm/
├── src/
│   ├── types.rs            # Address, SlotKey, Word, AccountState, WorldState, Transaction, TxAccessTrace
│   ├── u256.rs             # Zero-dependency 256-bit unsigned integer
│   ├── bal.rs              # EIP-7928 BlockAccessList, AccountChanges, SlotChanges, strict ordering checks
│   ├── crypto.rs           # Zero-dependency Keccak-256 and SHA-256
│   ├── encoding.rs         # Canonical EIP-7928 RLP encode/decode, block_access_list_hash, SSZ and hash_tree_root
│   ├── mpt.rs              # Merkle Patricia Trie: state root, receipts root, logs bloom
│   ├── system_calls.rs     # Index 0 (EIP-4788, EIP-2935) and index n+1 (EIP-4895 withdrawals)
│   ├── accesses.rs         # O(log m) latest_preceding, O(1)-amortized PrecedingCursor, linear spec
│   ├── plan.rs             # TxPreStateView, reconstruct_final_state
│   ├── evm.rs              # Prototype EVM with REVERT rollback and access tracing
│   ├── together.rs         # Multi-threaded 3-phase executor, BAL validator, sequential reference
│   ├── json.rs             # Small strict JSON parser (web API and test fixtures)
│   ├── web_api.rs          # JSON API behind the web demo
│   ├── main.rs             # CLI demo: lifecycle, attacks, benchmark
│   └── bin/web.rs          # Local-only demo HTTP server
├── web/index.html          # Excalidraw-style interactive demo page
├── tests/
│   ├── equivalence_tests.rs     # Hashes, RLP/SSZ, binary search, lifecycle, attacks
│   ├── execution_spec_tests.rs  # Trie vectors, RLP strictness, BAL validation, EVM semantics, differential test
│   ├── official_state_tests.rs  # Official Ethereum state tests (Cancun) harness
│   ├── regression_tests.rs      # One test per fixed bug
│   └── fixtures/legacytests/    # Vendored subset of ethereum/legacytests (MIT)
├── proofs/                 # AnTT proofs (70/70 admitted, 0 holes, 0 axioms)
│   ├── antt-project.json
│   └── src/{Lib,Accesses,BinarySearch,Plan,Together,Lifecycle,Validation}.antt
├── rattle/                 # Rattle sources and Bazel module (not yet built)
├── docs/
│   ├── audit.md            # Security and correctness audit, findings and fixes
│   └── diagrams/           # SVG diagrams used in this README
├── scripts/
│   ├── verify-proofs.sh    # Runs `antt check --no-cache` and checks the 70/70 count
│   └── build-rattle-elf.sh # Experimental Rattle ELF build (x86-64 Linux)
├── LICENSE-MIT, LICENSE-APACHE
└── .github/workflows/ci.yml  # Clippy, tests, official state tests, demo, AnTT 70/70
```

---

## Quick Start

### 1. Tests and CLI demo (no external dependencies)

```bash
git clone https://github.com/Adityaakr/parallel-rattle-evm.git
cd parallel-rattle-evm

cargo test
cargo run --release
```

### 2. Web demo

```bash
cargo run --release --bin web -- --port 8792 --antt-dir ../rattle/antt
# Open http://127.0.0.1:8792/
```

The server listens on `127.0.0.1` only and is meant for local use. The page loads its fonts from Google Fonts.

### 3. Re-check the 70 AnTT proofs (`--no-cache`)

Works on macOS (Apple Silicon) and Linux. CI uses `anthropics/rattle` commit `3237c14`:

```bash
git init ../rattle
git -C ../rattle fetch --depth 1 https://github.com/anthropics/rattle.git 3237c1496bb7566637d2bacf51c67d8c984d4e56
git -C ../rattle checkout --detach FETCH_HEAD
(cd ../rattle/antt && cargo build -p antt)
./scripts/verify-proofs.sh ../rattle/antt
```

### 4. Experimental: Rattle ELF (x86-64 Linux only)

Needs an x86-64 Linux (AVX2) host with Bazel/Bazelisk and a bootstrapped `anthropics/rattle` checkout. Not yet run to completion:

```bash
./scripts/build-rattle-elf.sh ../rattle
```

---

## Security

[`docs/audit.md`](docs/audit.md) records a security and correctness audit of the engine, the HTTP API and the web page: what was found, what was fixed, and what remains. This is research code; do not run it on untrusted input in production.

---

## Licence

Licensed under either of

- Apache License, Version 2.0 ([`LICENSE-APACHE`](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT licence ([`LICENSE-MIT`](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this work, as defined in the Apache-2.0 licence, shall be dual-licensed as above, without any additional terms or conditions.

The vendored Ethereum tests in `tests/fixtures/legacytests/` keep their own MIT licence ([`tests/fixtures/legacytests/LICENSE`](tests/fixtures/legacytests/LICENSE)).
