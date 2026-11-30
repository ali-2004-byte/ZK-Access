# Groth16 Proof Performance Report (B4 / T3)

This report records repeatable proof generation, verification, and proof size measurements for `circuits/age18.circom` (`age18-groth16-v1`).

## Environment

- **Timestamp (UTC):** `2026-11-30T16:18:15.330Z`
- **Node.js:** `v24.14.1` (`win32` / `x64`)
- **CPU:** `Intel(R) Core(TM) i7-7820HQ CPU @ 2.90GHz` (8 logical cores)
- **RAM:** 16,232 MB
- **Prover / Verifier:** `snarkjs` `0.7.6` (`groth16.fullProve` with `{ singleThread: true }`, `verifyAgeProof` from `src/app/proof-engine.mjs`)

## Methodology

- **Command:** `npm run zk:bench -- --write` (`node scripts/zk-benchmark.mjs --write`)
- **Pure-Crypto Fixtures:** Synthetic `birthDate` (`20081109`), `cutoff` (`20081109`), synthetic `salt`, and synthetic 248-bit `challengeHash` per sample. No real personal data is used.
- **End-to-End HTTP Fixtures (`httpEndToEnd`):** Isolated ephemeral in-memory `:memory:` `app` and `issuer` SQLite databases and loopback HTTP servers (`127.0.0.1`), synthetic `birthDate` (`2000-01-01`), injectable synthetic clock (advancing 61 s every 9 challenges to stay within `POST /api/challenges` rate limits), fresh challenge and Groth16 proof generated outside the verification timer, and HTTP round-trip timed across `POST /api/verifications` alongside server-reported `decisionLatencyMs`.
- **Warm-up handling:** 2 unmeasured warm-up runs precede the 10 measured runs in each suite to initialize V8 JIT and snarkjs's `curve_bn128` WebAssembly state.
- **Sample count:** 10 measured runs per suite (`samples: 10`).
- **Raw results:** Stored in [zk-benchmark-results.json](benchmarks/zk-benchmark-results.json).

## Summary Statistics

### Groth16 Proving & Verification

| Metric | Min | Median | Mean | Max |
| --- | --- | --- | --- | --- |
| Proof generation time (ms) | 727.75 | 799.66 | 833.32 | 1023.00 |
| Verification time (ms) | 17.54 | 23.78 | 23.29 | 30.39 |
| Proof JSON size (bytes) | 721 | 724.00 | 723.80 | 726 |
| Public signals JSON size (bytes) | 247 | 249.00 | 248.90 | 250 |

### End-to-End HTTP `POST /api/verifications` (`httpEndToEnd`)

| Metric | Min | Median | Mean | Max |
| --- | --- | --- | --- | --- |
| Server `decisionLatencyMs` (ms) | 21 | 24.50 | 24.90 | 30 |
| Client `endToEndHttpMs` (ms) | 23.64 | 29.31 | 29.18 | 34.78 |

## Limitations of Local Measurements

- Measurements were collected on a single developer laptop in Node.js (`singleThread: true`), not inside a browser tab; browser WASM execution, WebWorker startup, and artifact download (`age18.wasm` + `age18_final.zkey`) add initial latency on the first proof.
- `httpEndToEnd` uses in-memory SQLite (`:memory:`) over local loopback (`127.0.0.1`) rather than disk-backed WAL SQLite under concurrent multi-client load, and measures `POST /api/verifications` round-trip (`decisionLatencyMs` includes strict JSON parsing, Ed25519 signature verification, Groth16 verification, loopback issuer status lookup, and SQLite transaction commit).
- Timing varies with CPU load, power management, and hardware; these numbers establish a local baseline for the classroom demo rather than a production SLA.
