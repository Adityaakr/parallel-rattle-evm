# Security and correctness audit

**Date:** 24 December 2026
**Code audited:** commit `d403ce9` (the state of `main` before this audit), plus the fixes listed here
**Scope:** the Rust library (`src/`), the local demo HTTP server (`src/bin/web.rs`, `src/web_api.rs`), the demo page (`web/index.html`), the proof-check script and CI workflow, and the claims in the README and diagrams.

This audit follows an independent review of the repository (December 2026) that found the README overstated what the project does and that several inputs crashed the engine. Every finding from that review that was in scope is covered below, along with issues found during this audit.

## How it was checked

- Read the code paths that take outside input: the EVM interpreter, the RLP, SSZ and JSON decoders, the parallel executor, the HTTP server and the page's rendering code.
- `cargo clippy --all-targets -- -D warnings` and `cargo test` on Rust 1.97.0.
- The official Ethereum state tests (Cancun `GeneralStateTests` from `ethereum/legacytests`), all 15,448 cases outside `stTimeConsuming` and `vmPerformance`, each run inside `catch_unwind` to count crashes.
- A random-input test of the RLP decoder (`rlp_decoder_never_panics_on_random_input`).
- A before-and-after timing of a call-heavy contract to measure the snapshot cost.
- The demo server run locally and probed with `curl`: foreign `Host` and `Origin` headers, path traversal in `/api/source`, deeply nested JSON, wrong methods, overlong lines. The page was loaded in headless Chromium to check that it still renders under the new Content Security Policy.
- `git grep` for `unsafe`, and a scan of tracked files and the full git history for keys, tokens and local paths.

## Summary

| ID | Severity | Area | Finding | Status |
|---|---|---|---|---|
| E1 | High | EVM | Zero-length memory range at a huge offset panics; an ordinary Solidity ETH transfer crashed the block | Fixed |
| E2 | High | RLP | Length prefix overflow panics the BAL decoder | Fixed |
| E3 | High | Executor | A panicking worker thread crashed the caller | Fixed |
| E4 | High | EVM | Each call copied the whole state overlay: a 10M-gas block took 24 s | Fixed |
| E5 | Medium | Executor | Deep call recursion can overflow a worker's stack (debug builds) and abort the process | Fixed |
| E6 | Low | EVM | Nonce `2^64 - 1` overflowed | Fixed |
| E7 | High | EVM | Memory was allocated before its gas was charged, and call arguments were copied for free: cheap calls could force gigabytes of memory writes | Fixed |
| C1 | Correctness | Receipts | Receipts root left out the logs bloom, so it never matched Ethereum's | Fixed |
| C2 | Correctness | JSON | Non-ASCII strings were mangled; `\u`, `\b`, `\f` escapes rejected | Fixed |
| W1 | High | HTTP | `Access-Control-Allow-Origin: *` on every response | Fixed |
| W2 | High | HTTP | No `Host` check (DNS rebinding) | Fixed |
| W3 | Medium | HTTP | Any web page could make the browser POST to the API, including the endpoint that runs the proof-check script | Fixed |
| W4 | Medium | HTTP | Unbounded request lines, threads and concurrent heavy jobs | Fixed |
| W5 | Medium | HTTP | Panics (`.expect`, `.unwrap`) in handlers and startup | Fixed |
| W6 | Low | Page | Server strings inserted with `innerHTML` unescaped; no security headers | Fixed |
| W7 | Info | Page | Fonts loaded from Google Fonts | Documented, not changed |
| W8 | Info | HTTP | `/api/source` path traversal | Not vulnerable (allowlist) |
| R1 | High | CI | CI failed on every run | Fixed |
| R2 | Medium | Docs | README and diagrams claimed more than the code does | Fixed |
| R3 | Low | Legal | No licence files, though `Cargo.toml` declares `MIT OR Apache-2.0` | Fixed |

## Engine findings

### E1. Zero-length memory range at a huge offset panics (High)

`KECCAK256`, `LOG0`–`LOG4`, the argument range of the `CALL` family, `RETURN`, `REVERT` and `RETURNDATACOPY` sliced memory as `memory[offset..offset + len]` even when `len` was 0. The EVM allows any offset when the length is 0, and compiled contracts produce such ranges: the review's Solidity-shaped `to.call{value: 1}("")` was one. Slicing past the end of memory panicked and took down the whole block (the review counted 22 crashes in the official tests).

**Fix:** `evm::mem_range` converts every (offset, length) pair before use. Length 0 becomes the empty range at 0 whatever the 256-bit offset is, and a non-empty range that does not fit runs out of gas. `RETURNDATACOPY` still checks its source offset when the length is 0.
**Tests:** `solidity_style_eth_transfer_does_not_panic`, `zero_length_memory_ranges_at_huge_offsets_do_not_panic` (eight opcodes, offsets up to `2^256 - 1`), `non_empty_or_out_of_bounds_ranges_at_huge_offsets_still_fail`. The official tests now run 13,499 cases with 0 panics.

### E2. RLP length prefix overflow (High)

In the long-form string and list headers (`0xb8`–`0xbf`, `0xf8`–`0xff`), `hdr_len + payload_len` was added without a check. Nine bytes of `0xff` made the sum overflow and `decode_bal_rlp` panic (or, in release builds, wrap and slice out of bounds).

**Fix:** `encoding::check_payload_fits` uses `checked_add` and rejects lengths past the end of the input.
**Tests:** `rlp_decoder_rejects_huge_length_prefixes_without_panicking`, `rlp_decoder_never_panics_on_random_input`.

### E3. A worker panic crashed the caller (High)

The parallel executors joined worker threads with `.expect(...)`, so a panic in any worker became a panic in the caller (and in the web server, a dropped connection).

**Fix:** `together::run_tx_workers` and `join_worker` join every handle and turn a panic into `BlockExecutionError::WorkerPanicked { worker, message }`. The web API reports it as a normal error.
**Tests:** `worker_panic_becomes_an_error_not_a_crash`, `healthy_worker_result_is_passed_through` (unit tests in `src/together.rs`).

### E4. Quadratic call snapshots (High, denial of service)

Every `CALL`, `DELEGATECALL` and `STATICCALL` cloned the transaction's entire write overlay so it could be restored on revert. A contract that writes transient storage and then calls in a loop makes each clone bigger than the last: a 10M-gas transaction took 24 seconds.

**Fix:** a journal. Each write records the previous value; a snapshot is just the journal length, and a revert pops entries back to it.
**Measured** (release build, same machine, TSTORE + CALL loop):

| Gas | Before | After |
|---:|---:|---:|
| 0.5M | 53 ms | 0 ms |
| 1M | 193 ms | 1 ms |
| 2M | 509 ms | 2 ms |
| 10M | 24,115 ms | 15 ms |

**Tests:** `reverted_subcall_undoes_only_its_own_writes`, plus the existing revert tests and the official `stRevertTest` group.

### E5. Stack overflow on deep calls (Medium)

Each nested call is a native recursion of `run_frame`. In debug builds a frame uses about 50 KiB of stack, so 64 nested calls need about 3 MiB, more than the 2 MiB a spawned thread gets by default. A stack overflow cannot be caught: it aborts the whole process. A self-calling contract triggered it in `cargo test`.

**Fix:** `evm::EVM_THREAD_STACK_BYTES` (16 MiB); the executor's workers and the web server's connection threads are spawned with it. `execute_tx`'s documentation tells other callers to do the same.
**Test:** `self_recursive_calls_hit_the_depth_limit_without_stack_overflow`.

### E6. Nonce overflow (Low)

A sender with nonce `2^64 - 1` made `nonce + 1` overflow (a panic in debug builds, a wrap to 0 in release).
**Fix:** such a transaction is invalid (`InvalidTransactionError::NonceMaxValue`), as in EIP-2681.
**Test:** `nonce_at_u64_max_is_an_invalid_transaction`.

### E7. Memory work not paid for by gas (High, denial of service)

Two paths let a cheap call cause megabytes of memory writes. `ensure_memory` allocated and zeroed up to 4 MiB before its gas was charged, so a callee given 100 gas could trigger the allocation and then run out of gas. The `CALL` family also copied its whole argument range on every call, although the caller pays for that memory only once. A loop of such calls is a valid transaction.

**Fix:** `evm::memory_expansion` only computes the cost and the new length; the interpreter charges the cost and then resizes. Call arguments are borrowed from the caller's memory instead of copied. Results and gas are unchanged.
**Measured** (release build, same machine, one 40M-gas transaction):

| Loop of 100-gas calls | Before | After |
|---|---:|---:|
| Callee cannot afford a 4 MiB expansion | 5,794 ms | 19 ms |
| 3 MiB of arguments per call | 7,314 ms | 13 ms |

**Test:** `cheap_calls_cannot_force_megabytes_of_memory_work`.

### C1. Receipts root without the logs bloom (Correctness)

Receipts were encoded as `[status, cumulative_gas, logs]`; Ethereum's legacy receipt is `[status, cumulative_gas, logs_bloom, logs]`. The receipts root therefore never matched any client's.
**Fix:** `mpt::logs_bloom` (Yellow Paper 2048-bit bloom) and `mpt::encode_receipt`.
**Tests:** `receipts_root_matches_go_ethereum_t8n_example` (root `0x056b23fb…a2d2` from go-ethereum's `cmd/evm/README.md`), `logs_bloom_matches_go_ethereum_vector` (go-ethereum's `TestBloomExtensively`), `logs_bloom_sets_bits_for_address_and_topics`.

### C2. JSON strings (Correctness)

The parser pushed each byte of a string as a `char`, turning every multi-byte UTF-8 character into mojibake, and it rejected the standard `\u`, `\b` and `\f` escapes. Not a safety issue (it never panicked, and nesting was already limited to 32 levels), but the official test fixtures need a correct parser.
**Fix:** collect bytes and decode once as UTF-8; support every JSON escape, including surrogate pairs.

## HTTP server and page findings

The demo server is for local use: it listens on `127.0.0.1` only. The risk is a web page the user visits in the same browser, which can make requests to `localhost`.

### W1. Wildcard CORS (High)

Every response carried `Access-Control-Allow-Origin: *`, and `OPTIONS` pre-flights were answered with permissive headers, so any website could read every API response.
**Fix:** no CORS headers at all. The page is served from the same origin and does not need them.

### W2. DNS rebinding (High)

The server accepted any `Host` header. A site could point its own domain at `127.0.0.1` and then call the API as same-origin, bypassing the browser's protections.
**Fix:** the `Host` must be `127.0.0.1`, `localhost` or `[::1]` with the server's port; anything else gets `421 Misdirected Request`.
**Test:** `host_header_must_name_this_loopback_server`.

### W3. Cross-site POSTs (Medium)

Without an origin check, any page could make the browser send "simple" POST requests (no pre-flight) to `/api/run-block`, `/api/benchmark` and `/api/verify-proofs`. The last one runs `scripts/verify-proofs.sh`. The command line is fixed (no request data reaches it), so this was not command injection, but it let any site burn the user's CPU on demand.
**Fix:** a POST whose `Origin` header is present and is not this server is refused with `403`.
**Test:** `post_origin_must_be_this_server`.

### W4. Unbounded resources (Medium)

Request and header lines were read with no length limit, every connection got its own unbounded thread, and any number of block runs, benchmarks and proof checks could run at once.
**Fix:** the request line and each header line are capped at 8 KiB (`400` or `431` beyond; the existing 64 KiB body limit stays), at most 32 connections are handled at once (`503` beyond), at most 2 block runs or benchmarks run together (`429` beyond), and only one proof check runs at a time (`429`). `Transfer-Encoding` bodies are refused (`501`) rather than misread.
**Test:** `overlong_lines_are_refused`.

### W5. Panics in the server (Medium)

`TcpListener::bind(...).expect`, `env::current_dir().unwrap()`, and `.expect` inside the run-block and benchmark handlers could panic. Unknown command-line flags were silently ignored, and a bad `--port` silently became 8792.
**Fix:** start-up errors print a usage message and exit with status 2; handler failures become `500` responses; each connection runs inside `catch_unwind` so even an unexpected panic returns `500` instead of dropping the connection; methods other than those an endpoint supports get `405`.

### W6. Page rendering and headers (Low)

The page built HTML with template strings and `innerHTML`, inserting server-provided text (transaction descriptions, revert reasons, storage keys and values, error messages) unescaped. Today the server only returns fixed or computed values, so this was not exploitable, but any future endpoint that echoed input would have been an XSS.
**Fix:** every server string goes through `esc()`; network errors are caught and shown. HTML responses carry a Content Security Policy (`default-src 'none'`, scripts and styles inline only, fonts from Google Fonts, `connect-src 'self'`, `frame-ancestors 'none'`), and all responses carry `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.

### W7. Google Fonts (Info)

The page loads its fonts from `fonts.googleapis.com` and `fonts.gstatic.com`, which tells Google the user opened it. Left as is and noted in the README; vendoring the fonts would remove the request.

### W8. Path traversal in `/api/source` (Info, not vulnerable)

`/api/source?file=` maps a fixed list of names to paths and rejects anything else; `../../etc/passwd` returns "unknown source file". No change needed.

## Repository findings

### R1. CI was red (High)

All four runs of the public workflow had failed. `scripts/verify-proofs.sh` copied the proofs to a temporary directory and wrote the checker's relative path (`../rattle/antt`) into the copied project file, where it no longer pointed anywhere.
**Fix:** the script makes both paths absolute, checks the checker's exit status, and requires the exact count of 70 admitted declarations with 0 rejected. The workflow now runs clippy with warnings as errors, the tests, the official state tests and the demo on a pinned Rust 1.97.0, and checks the proofs with the AnTT checker pinned to `anthropics/rattle` commit `3237c14`. It has read-only permissions. The Rattle ELF job runs only when started by hand and is labelled experimental.

### R2. Overstated claims (Medium)

The README, badges, diagrams, `Cargo.toml` and comments said "full U256 EVM", "official Ethereum spec tests", "verified Linux ELF", "mathematically impossible", showed a 7.33x speed-up, and gave the proof count as 57 in some places and 70 in others. In fact the EVM is a prototype (42.1% of the official Cancun state tests), the "official" tests were hand-written, the ELF has never been built, the proofs cover the method rather than the code, and the measured speed-up is a median of about 2.8x on 8 threads (range 1.9x to 3.9x) on a compute-heavy workload.
**Fix:** every claim now says what is true and how it was measured; see the README's status table and known limits.

### R3. Licence files (Low)

`Cargo.toml` declared `MIT OR Apache-2.0` but the repository had no licence text. Added `LICENSE-MIT` and `LICENSE-APACHE` and a Licence section in the README. The vendored Ethereum tests keep their own MIT licence.

### Clean results

- No `unsafe` code anywhere in `src/` or `tests/`.
- No external crates: `Cargo.lock` lists only this package.
- No keys, tokens or private paths found in tracked files or in the git history.

## Remaining known issues

These are outside the scope of this audit's fixes and are listed in the README's [known limits](../README.md#known-limits):

- The EVM is incomplete: missing opcodes and precompiles, several gas rules wrong, call depth 64, no signature checks. It must not be used on real blocks.
- A transaction's gas limit is not checked against the block's remaining gas before execution, and EIP-2929 warm sets are not rolled back when a call fails.
- Contract code is copied on every `EXTCODESIZE`, `EXTCODEHASH` and call, hashed again on every `EXTCODEHASH`, and scanned for jump destinations on every call, for 100 gas once the account is warm. The cost grows with the size of the target's code.
- Four EIP-7928 rules are not followed (fee recipient at zero tip, out-of-gas `SSTORE`, list size limit, EIP-7002/7251 calls), so BAL hashes could differ from other clients'.
- The 100-block differential test runs the same EVM on both sides; it checks the parallel machinery, not the EVM.
- The proofs trust AnTT's kernel and its `nat` native extension and have not been re-checked with AnTT's second, proved kernel. The Rattle sources have never been compiled.
- The web server is a local demo: no TLS, no authentication, not meant to be exposed beyond `127.0.0.1`.

## Follow-ups (not done here)

- Replace the prototype EVM with [`revm`](https://github.com/bluealloy/revm), or complete its opcodes, precompiles and gas rules.
- Follow the missing EIP-7928 rules above.
- Update the state root incrementally and hash in parallel, so plain-transfer blocks can gain from parallel execution.
- Build the Rattle program into an x86-64 ELF on Linux and publish the certificate.
- Re-check the proofs with AnTT's proved kernel on x86-64 Linux.
- Vendor the page's fonts.
