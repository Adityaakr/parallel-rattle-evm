# Vendored official Ethereum state tests

These files are an unmodified subset of the official Ethereum state tests from
[`ethereum/legacytests`](https://github.com/ethereum/legacytests), copied at commit
`1f581b8ccdc4c63acf5f2c5c1b155c690c32a8eb` (4 June 2025). They are © the Ethereum
Foundation and distributed under the MIT licence in [`LICENSE`](LICENSE).

Kept (all files in each directory, `Cancun/GeneralStateTests/...`):

- `VMTests/vmArithmeticTest`, `vmBitwiseLogicOperation`, `vmIOandFlowOperations`, `vmLogTest`, `vmTests`
- `stCallCodes`, `stChainId`, `stExample`, `stLogTests`, `stReturnDataTest`, `stRevertTest`,
  `stSLoadTest`, `stSStoreTest`, `stSelfBalance`, `stShift`, `stTransactionTest`

The directories were chosen to cover both areas the prototype EVM handles well (arithmetic,
bitwise, logs) and areas it does not (call value costs, refunds, return data), so the pass
rate is not cherry-picked. `tests/official_state_tests.rs` runs them; see the README for
the current numbers and for how to run the complete suite.
