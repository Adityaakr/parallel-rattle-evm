//! Official Ethereum state tests (Cancun), run against this repository's prototype EVM.
//!
//! The fixtures under `tests/fixtures/legacytests/` are an unmodified subset of
//! <https://github.com/ethereum/legacytests> (MIT licence, see the `LICENSE` file there).
//! `tests/fixtures/legacytests/README.md` records the upstream commit and the directories kept.
//!
//! For every `post.Cancun` entry the harness builds the pre-state, executes the single
//! transaction with `evm::execute_tx`, applies the write trace and compares:
//!
//! - the Merkle Patricia state root with the test's `hash`, and
//! - `keccak256(rlp(logs))` with the test's `logs`.
//!
//! A case passes only when both match (or, for a case that expects an exception, when the
//! engine rejects the transaction). The prototype EVM is incomplete, so many cases fail:
//! this test does **not** require them to pass. It requires that
//!
//! 1. no case panics, and
//! 2. the pass count does not drop below `MIN_PASSING` (a regression floor).
//!
//! It prints a per-directory table; the README publishes the totals.
//! Point `OFFICIAL_TESTS_DIR` at another `GeneralStateTests` tree to run a larger set.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use parallel_rattle_evm::crypto::keccak256;
use parallel_rattle_evm::evm::{apply_trace, execute_tx};
use parallel_rattle_evm::json::{parse_json, JsonValue};
use parallel_rattle_evm::mpt::encode_logs;
use parallel_rattle_evm::types::{
    AccountState, Address, BlockEnv, SlotKey, Transaction, WorldState,
};
use parallel_rattle_evm::u256::U256;

/// Regression floor: the number of cases that passed when this floor was last raised.
/// Raise it when the EVM improves; never lower it to hide a regression.
const MIN_PASSING: usize = 1008;

/// Every case in the vendored subset must be accounted for (pass, fail or skip).
const EXPECTED_CASES: usize = 2165;

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.len() % 2 == 1 {
        return hex_bytes(&format!("0{s}"));
    }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok())
        .collect()
}

fn hex_u256(s: &str) -> Option<U256> {
    let b = hex_bytes(s)?;
    if b.len() > 32 {
        return None;
    }
    Some(U256::from_be_slice(&b))
}

/// Parse a hex quantity into `u64`, saturating at `u64::MAX` (some tests use huge gas limits).
fn hex_u64_saturating(s: &str) -> Option<u64> {
    let v = hex_u256(s)?;
    Some(if v.fits_u64() { v.as_u64() } else { u64::MAX })
}

fn hex_address(s: &str) -> Option<Address> {
    let b = hex_bytes(s)?;
    let mut a = [0u8; 20];
    if b.len() > 20 {
        return None;
    }
    a[20 - b.len()..].copy_from_slice(&b);
    Some(Address(a))
}

fn get<'a>(v: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    v.as_object()?.get(key)
}

fn get_str<'a>(v: &'a JsonValue, key: &str) -> Option<&'a str> {
    get(v, key)?.as_str()
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Outcome {
    /// State root and logs hash match.
    Pass,
    /// The test expects an invalid transaction and the engine rejected it.
    PassRejected,
    WrongStateRoot,
    WrongLogs,
    /// The engine accepted a transaction the test says is invalid.
    WronglyAccepted,
    /// The engine rejected a transaction the test says is valid.
    WronglyRejected,
    Panic,
    /// Not modelled by this engine (blob or access-list transactions, malformed fees,
    /// values over 256 bits); counted but not run.
    Skipped,
}

impl Outcome {
    fn label(self) -> &'static str {
        match self {
            Outcome::Pass => "pass",
            Outcome::PassRejected => "pass (rejected as expected)",
            Outcome::WrongStateRoot => "wrong state root",
            Outcome::WrongLogs => "wrong logs",
            Outcome::WronglyAccepted => "accepted an invalid tx",
            Outcome::WronglyRejected => "rejected a valid tx",
            Outcome::Panic => "PANIC",
            Outcome::Skipped => "skipped (not modelled)",
        }
    }
    fn passed(self) -> bool {
        matches!(self, Outcome::Pass | Outcome::PassRejected)
    }
}

struct Case {
    group: String,
    name: String,
    pre: Arc<WorldState>,
    env: BlockEnv,
    tx: Option<Transaction>,
    expect_exception: bool,
    post_root: Vec<u8>,
    post_logs: Vec<u8>,
}

fn collect_json_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = match std::fs::read_dir(dir) {
        Ok(rd) => rd.filter_map(Result::ok).map(|e| e.path()).collect(),
        Err(_) => return,
    };
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect_json_files(&p, out);
        } else if p.extension().is_some_and(|e| e == "json") {
            out.push(p);
        }
    }
}

fn group_of(root: &Path, file: &Path) -> String {
    let rel = file.strip_prefix(root).unwrap_or(file);
    let parts: Vec<_> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_string())
        .collect();
    if parts.first().map(String::as_str) == Some("VMTests") && parts.len() > 2 {
        format!("{}/{}", parts[0], parts[1])
    } else {
        parts.first().cloned().unwrap_or_default()
    }
}

fn load_cases(root: &Path) -> Vec<Case> {
    let mut files = Vec::new();
    collect_json_files(root, &mut files);
    let mut cases = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file)
            .unwrap_or_else(|e| panic!("read {}: {e}", file.display()));
        let doc = parse_json(&text).unwrap_or_else(|e| panic!("parse {}: {e:?}", file.display()));
        let group = group_of(root, &file);
        for (name, t) in doc.as_object().expect("test file must be a JSON object") {
            let Some(posts) = get(t, "post")
                .and_then(|p| get(p, "Cancun"))
                .and_then(JsonValue::as_array)
            else {
                continue;
            };
            let env_json = get(t, "env").expect("env");
            let env = BlockEnv {
                number: hex_u64_saturating(get_str(env_json, "currentNumber").unwrap()).unwrap(),
                timestamp: hex_u64_saturating(get_str(env_json, "currentTimestamp").unwrap())
                    .unwrap(),
                coinbase: hex_address(get_str(env_json, "currentCoinbase").unwrap()).unwrap(),
                base_fee: get_str(env_json, "currentBaseFee")
                    .and_then(hex_u256)
                    .unwrap_or(U256::ZERO),
                gas_limit: hex_u64_saturating(get_str(env_json, "currentGasLimit").unwrap())
                    .unwrap(),
                chain_id: 1,
            };

            let mut pre = WorldState::new();
            for (addr, acct) in get(t, "pre").and_then(JsonValue::as_object).expect("pre") {
                let address = hex_address(addr).expect("pre address");
                let mut state = AccountState {
                    balance: hex_u256(get_str(acct, "balance").unwrap()).unwrap(),
                    nonce: hex_u64_saturating(get_str(acct, "nonce").unwrap()).unwrap(),
                    code: hex_bytes(get_str(acct, "code").unwrap()).unwrap(),
                    storage: BTreeMap::new(),
                };
                if let Some(storage) = get(acct, "storage").and_then(JsonValue::as_object) {
                    for (k, v) in storage {
                        let val = hex_u256(v.as_str().unwrap()).unwrap();
                        if !val.is_zero() {
                            state
                                .storage
                                .insert(SlotKey::from_u256(hex_u256(k).unwrap()), val);
                        }
                    }
                }
                pre.set_account(address, state);
            }
            let pre = Arc::new(pre);

            let txj = get(t, "transaction").expect("transaction");
            let is_blob =
                get(txj, "maxFeePerBlobGas").is_some() || get(txj, "blobVersionedHashes").is_some();
            for post in posts {
                let idx = get(post, "indexes").expect("indexes");
                let di = get(idx, "data").and_then(JsonValue::as_u64).unwrap() as usize;
                let gi = get(idx, "gas").and_then(JsonValue::as_u64).unwrap() as usize;
                let vi = get(idx, "value").and_then(JsonValue::as_u64).unwrap() as usize;
                let pick = |key: &str, i: usize| -> &str {
                    get(txj, key).and_then(JsonValue::as_array).unwrap()[i]
                        .as_str()
                        .unwrap()
                };
                let has_access_list = get(txj, "accessLists")
                    .and_then(JsonValue::as_array)
                    .and_then(|lists| lists.get(di))
                    .and_then(JsonValue::as_array)
                    .is_some_and(|l| !l.is_empty());
                let value = hex_u256(pick("value", vi));
                let gas_price = if let Some(gp) = get_str(txj, "gasPrice") {
                    hex_u256(gp)
                } else {
                    let max_fee = get_str(txj, "maxFeePerGas").and_then(hex_u256);
                    let max_tip = get_str(txj, "maxPriorityFeePerGas").and_then(hex_u256);
                    match (max_fee, max_tip) {
                        (Some(mf), Some(mp)) if mp <= mf && mf >= env.base_fee => {
                            let capped = env.base_fee.saturating_add(mp);
                            Some(if capped < mf { capped } else { mf })
                        }
                        _ => None,
                    }
                };
                let sender = get_str(txj, "sender").and_then(hex_address);
                let modelled = !is_blob && !has_access_list;
                let tx = match (modelled, sender, value, gas_price) {
                    (true, Some(sender), Some(value), Some(gas_price)) => Some(Transaction {
                        sender,
                        to: get_str(txj, "to")
                            .filter(|s| !s.is_empty())
                            .map(|s| hex_address(s).unwrap()),
                        value,
                        nonce: hex_u64_saturating(get_str(txj, "nonce").unwrap()).unwrap(),
                        gas_limit: hex_u64_saturating(pick("gasLimit", gi)).unwrap(),
                        gas_price,
                        data: hex_bytes(pick("data", di)).unwrap(),
                    }),
                    _ => None,
                };
                cases.push(Case {
                    group: group.clone(),
                    name: format!("{name}[d{di},g{gi},v{vi}]"),
                    pre: Arc::clone(&pre),
                    env: env.clone(),
                    tx,
                    expect_exception: get(post, "expectException").is_some(),
                    post_root: hex_bytes(get_str(post, "hash").unwrap()).unwrap(),
                    post_logs: hex_bytes(get_str(post, "logs").unwrap()).unwrap(),
                });
            }
        }
    }
    cases
}

fn run_case(c: &Case) -> Outcome {
    let Some(tx) = &c.tx else {
        return Outcome::Skipped;
    };
    match execute_tx(&*c.pre, &c.env, tx, 1) {
        Err(_) if c.expect_exception => Outcome::PassRejected,
        Err(_) => Outcome::WronglyRejected,
        Ok(_) if c.expect_exception => Outcome::WronglyAccepted,
        Ok(out) => {
            let mut state = (*c.pre).clone();
            apply_trace(&mut state, &out.trace);
            state.canonicalize();
            if state.state_root().0.as_slice() != c.post_root.as_slice() {
                Outcome::WrongStateRoot
            } else if keccak256(&encode_logs(&out.receipt.logs)).0.as_slice()
                != c.post_logs.as_slice()
            {
                Outcome::WrongLogs
            } else {
                Outcome::Pass
            }
        }
    }
}

#[test]
fn official_cancun_state_tests() {
    let root = std::env::var_os("OFFICIAL_TESTS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/legacytests/Cancun/GeneralStateTests")
        });
    let custom_dir = std::env::var_os("OFFICIAL_TESTS_DIR").is_some();
    let cases = Arc::new(load_cases(&root));
    assert!(
        !cases.is_empty(),
        "no official test cases found under {}",
        root.display()
    );

    // Silence the default panic message for cases that panic; they are counted instead.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));

    let next = Arc::new(AtomicUsize::new(0));
    let results = Arc::new(Mutex::new(vec![Outcome::Skipped; cases.len()]));
    let workers: Vec<_> = (0..3)
        .map(|_| {
            let (cases, next, results) =
                (Arc::clone(&cases), Arc::clone(&next), Arc::clone(&results));
            std::thread::Builder::new()
                .stack_size(64 << 20)
                .spawn(move || loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    if i >= cases.len() {
                        break;
                    }
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        run_case(&cases[i])
                    }))
                    .unwrap_or(Outcome::Panic);
                    results.lock().unwrap()[i] = outcome;
                })
                .expect("spawn test worker")
        })
        .collect();
    for w in workers {
        w.join().expect("test worker");
    }
    std::panic::set_hook(default_hook);

    let results = results.lock().unwrap();
    let mut by_group: BTreeMap<&str, BTreeMap<Outcome, usize>> = BTreeMap::new();
    let mut totals: BTreeMap<Outcome, usize> = BTreeMap::new();
    for (c, &o) in cases.iter().zip(results.iter()) {
        *by_group
            .entry(c.group.as_str())
            .or_default()
            .entry(o)
            .or_default() += 1;
        *totals.entry(o).or_default() += 1;
    }

    println!("\nOfficial Cancun state tests under {}", root.display());
    println!(
        "{:<34} {:>6} {:>6} {:>6} {:>6}",
        "group", "cases", "run", "pass", "pass%"
    );
    for (group, counts) in &by_group {
        let all: usize = counts.values().sum();
        let run = all - counts.get(&Outcome::Skipped).copied().unwrap_or(0);
        let pass: usize = counts
            .iter()
            .filter(|(o, _)| o.passed())
            .map(|(_, n)| n)
            .sum();
        let pct = if run == 0 {
            0.0
        } else {
            100.0 * pass as f64 / run as f64
        };
        println!("{group:<34} {all:>6} {run:>6} {pass:>6} {pct:>5.1}%");
    }
    let all: usize = totals.values().sum();
    let skipped = totals.get(&Outcome::Skipped).copied().unwrap_or(0);
    let run = all - skipped;
    let passing: usize = totals
        .iter()
        .filter(|(o, _)| o.passed())
        .map(|(_, n)| n)
        .sum();
    println!("\nTotals ({all} cases, {run} run, {skipped} skipped as not modelled):");
    for (o, n) in &totals {
        println!("  {:<30} {n}", o.label());
    }
    println!(
        "  pass rate on cases run: {passing}/{run} = {:.1}%",
        100.0 * passing as f64 / run.max(1) as f64
    );
    for (c, &o) in cases.iter().zip(results.iter()) {
        if o == Outcome::Panic {
            println!("  PANIC: {} {}", c.group, c.name);
        }
    }

    assert_eq!(
        totals.get(&Outcome::Panic).copied().unwrap_or(0),
        0,
        "a case panicked"
    );
    if !custom_dir {
        assert_eq!(
            all, EXPECTED_CASES,
            "vendored case count changed; update EXPECTED_CASES"
        );
        assert!(
            passing >= MIN_PASSING,
            "pass count {passing} fell below the regression floor {MIN_PASSING}"
        );
    }
}
