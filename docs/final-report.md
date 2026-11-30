# ZK Access Final Technical Report

**Project:** Proposal 19 — ZK Access: Privacy-Preserving Eligibility Proof (Class 2, Group 4)  
**Scope:** Local age-eligibility zero-knowledge proof demonstrator built on Node.js `v24.14.1`, Express 5, `node:sqlite`, Circom `2.2.3`, and `snarkjs` `0.7.6`.  
**Submission PDF:** [ZK_Access_Final_Report.pdf](ZK_Access_Final_Report.pdf) (compiled reproducibly from [zk-access-report.typ](report/zk-access-report.typ)).  
**Team Ownership (Git-Verified):** **Abdullah Mushtaq (`23L-0892`)** — Member A (`PR #1–#7` API/identity/DB); **Muhammad Abdullah (`23L-0505`)** — Member B (`dd7fecb`–`fe0dead` circuit checks/prover/benchmarks); **Ali Hassan (`23L-0690`)** — System design, coordination, initial cross-role groundwork (`8f7cc57`–`f532738`) + Member C (`351dd8e`–`7ea9634` browser UIs/demo); **Sheraz Malik (`23L-0572`)** — Member D (`cef7909`–`bb0fd85` threat/test matrices, hardening, `d4-rehearsal`, Chromium QA & final PDF).

---

## 1. Proposal Functional Requirement Traceability (`FR-1` – `FR-6`)

| Requirement | Summary | Implementation Modules | Verification & Evidence |
| --- | --- | --- | --- |
| **FR-1** Credential setup | Validate birth date & salt; sign 5 public fields with Ed25519; emit 9-field private file (`<= 4 KB`); store metadata without birth date or salt. | `src/issuer/server.mjs`, `src/issuer/issuance-handlers.mjs`, `src/issuer/birth-date.mjs`, `src/credential-signing.mjs`, `src/credential-json.mjs`, `src/db/issuer-records.mjs`, `src/issuer/public/` | `test/issuer-date.test.mjs`, `test/credential-signing.test.mjs`, `test/credential-json.test.mjs`, `test/issuance-verification.test.mjs` |
| **FR-2** Circuit & proof workflow | Circom age circuit proves private `birthDate <= cutoff` & Poseidon commitment opening against `challengeHash` and `requestTag`. | `circuits/age18.circom`, `src/age-policy.mjs`, `src/calendar-date.mjs`, `src/zk/poseidon.mjs`, `src/zk/challenge-hash.mjs`, `src/zk/artifacts.mjs`, `zk/artifacts/` | `test/age-policy.test.mjs`, `test/age18-truth-table.test.mjs`, `test/zk-contract.test.mjs`, `scripts/zk-check.mjs` |
| **FR-3** Proof generation | Operator imports private credential in browser, verifies artifact SHA-256 hashes, generates Groth16 witness/proof locally, and sends only public fields + proof + `publicSignals`. | `src/app/browser-assets.mjs`, `src/app/public/prover-client.mjs`, `src/app/public/operator.html`, `src/app/verification-request.mjs` | `test/browser-pages.test.mjs`, `test/browser-proving.test.mjs`, `test/verification-request.test.mjs` |
| **FR-4** Verifier | Verify CSRF/session/role, strict JSON shape (`<= 16 KB` app / `64 KB` body cap, `415`/`413`/`400` audited), signal bindings, Ed25519 signature, loopback issuer status, credential expiry, and Groth16 proof. | `src/app/server.mjs`, `src/app/verification-handlers.mjs`, `src/app/proof-engine.mjs`, `src/app/issuer-status-client.mjs`, `src/issuer/status-router.mjs`, `src/http/json-body.mjs` | `test/issuance-verification.test.mjs`, `test/issuer-status.test.mjs`, `test/endpoint-authorization.test.mjs`, `scripts/d4-rehearsal.mjs` |
| **FR-5** Replay protection | Single-use SHA-256-hashed nonces stored in SQLite, atomic `issued -> verifying -> used` transitions, restart claim recovery, rate-limited challenges (`10/min`), fail-closed `503 ISSUER_UNAVAILABLE` preserving retryability. | `src/app/challenge-handlers.mjs`, `src/app/verification-handlers.mjs`, `src/db/app-records.mjs`, `src/contracts/verification-result.mjs` | `test/issuance-verification.test.mjs` (replay, concurrent race, expiry, crash recovery), `scripts/d4-rehearsal.mjs` |
| **FR-6** Performance dashboard & governance | Role-guarded result history & filters, admin rule configuration (`minimumAge` `13–25`, confirmation on high-impact changes), append-only audit log with stable paging, scheduled retention purge (`90d`/`7d`), and CSV/JSON export with formula neutralization. | `src/app/result-handlers.mjs`, `src/app/rule-handlers.mjs`, `src/app/audit-handlers.mjs`, `src/db/audit-store.mjs`, `src/db/retention.mjs`, `src/app/public/` | `test/report-export.test.mjs`, `test/rule-configuration.test.mjs`, `test/retention.test.mjs`, `test/sessions-login.test.mjs`, `scripts/d4-rehearsal.mjs` |

---

## 2. Layered Architecture & Trust Boundaries

The system implements the Proposal's five-layer structure across two isolated Node processes:

1. **Browser interface (`src/app/public/`, `src/issuer/public/`):** Role-specific plain-JavaScript UIs enforce local witness handling and verify committed ZK WASM/key SHA-256 digests (`zk/artifacts/manifest.json`) before proving.
2. **API / service layer (`src/http/`, `src/app/`, `src/issuer/`):** Uniform cookie sessions (`HttpOnly; SameSite=Strict`), CSRF tokens on writes, strict role authorization (`mayUseAppAction` / `mayUseIssuerAction`), scrypt password verification with persistent IP/username lockouts, and hardened raw/strict JSON parsing (`rawJsonBody` / `strictJsonBody`).
3. **Security engine (`circuits/age18.circom`, `src/app/proof-engine.mjs`, `src/age-policy.mjs`, `src/credential-signing.mjs`):** Independent pure verification/signing modules check Groth16 validity (`age18-groth16-v1`), Ed25519 signatures (`ZKACCESS-CRED-V1`), and UTC age cutoffs, capturing rule version and timings per decision.
4. **Repository & audit layer (`src/db/`):** Separate `.local/app/app.sqlite` and `.local/issuer/issuer.sqlite` databases (`WAL` mode) store hashed session/challenge tokens, sanitized verification results, and trigger-protected append-only `audit_events` purged only inside `retention_guard` windows.
5. **Test-fixture & QA automation layer (`test/`, `scripts/`):** Synthetic fixtures (`2000-01-01`, `2008-11-09`, `2015-01-01`), deterministic Ed25519 vectors, repeatable benchmarks (`zk-benchmark.mjs`), and isolated `os.tmpdir()` dual-service rehearsal (`d4-rehearsal.mjs`).

For full data-flow diagrams and all 11 analyzed threats (`T01`–`T11`), see [threat-model.md](threat-model.md).

---

## 3. Verification, Security & QA Results (`T1`, `T2`, `T4`, `T-final`)

| Gate / Suite | Command | Result | Coverage Summary |
| --- | --- | --- | --- |
| Automated unit & integration tests | `npm test` | **100 / 100 passed (100%, 0 failed)** | Age boundary truth table (`AGE-01..07`), Ed25519 signing vectors, JSON/schema/charset/`>64 KB` audit hardening, status router (`413`/`415`/`503`), role matrix, lockouts, sessions, rule confirmation, append-only audit triggers, retention purge, CSV neutralization, browser proving workflow. |
| Groth16 artifact & proof sanity check | `npm run zk:check` | **Passed** (`720 B`–`725 B` synthetic proof) | Proves valid boundary witness and rejects underage witness (`Age18_76` line 27); artifact SHA-256 digests against `zk/artifacts/manifest.json` are verified by `npm run zk:setup`, `src/app/browser-assets.mjs`, and `test/browser-proving.test.mjs`. |
| Isolated `D4` dual-service rehearsal | `npm run rehearse:d4` | **Passed (`11,620 ms`, 15 / 15 checks)** | Isolated `ZK_ACCESS_ROOT` (`os.tmpdir()`) relative-path rejection; live `issuer` + `app` `/health`; issue -> `PROOF_VALID` -> `CHALLENGE_REPLAYED` -> minor witness reject & `PROOF_INVALID` -> revoke -> `CREDENTIAL_REVOKED` -> viewer `403 AUTH_DENIED` -> rule confirmation (`409`) & restore (`ruleVersion: 3`) -> CSV export -> `app` process crash/restart preserving session, preserving replay, and recovering `'verifying'` challenge cleanly. |

**Acceptance threshold check:** Automated test pass rate is **100%** (`100 / 100`), exceeding the Proposal's `80%` threshold with zero unresolved critical authorization, injection, secret-exposure, or unsafe-file-handling defects. Detailed case-by-case evidence for `AGE-01..07`, `CRED-01..16`, `REPLAY-01..13`, `T3`, `T4`, and `T-final` is recorded in [test-matrix.md](test-matrix.md).

---

## 4. Performance Results (`T3`)

Measured via `npm run zk:bench -- --write` on `Node v24.14.1` (`win32`/`x64`, `Intel(R) Core(TM) i7-7820HQ CPU @ 2.90GHz`, 8 cores, `16,232 MB` RAM, `snarkjs 0.7.6`), `2` unmeasured warm-up runs and `10` measured runs per suite ([performance.md](performance.md), [zk-benchmark-results.json](benchmarks/zk-benchmark-results.json)):

| Suite | Metric | Min | Median | Mean | Max |
| --- | --- | --- | --- | --- | --- |
| Pure crypto (`groth16`) | Proof generation (ms, `singleThread: true`) | 727.75 | 799.66 | 833.32 | 1023.00 |
| Pure crypto (`groth16`) | Verifier execution `verifyAgeProof` (ms) | 17.54 | 23.78 | 23.29 | 30.39 |
| Pure crypto (`groth16`) | Proof JSON size (bytes) | 721 | 724.00 | 723.80 | 726 |
| Pure crypto (`groth16`) | Public signals JSON size (bytes) | 247 | 249.00 | 248.90 | 250 |
| HTTP `POST /api/verifications` (`httpEndToEnd`) | Server `decisionLatencyMs` (ms) | 21 | 24.50 | 24.90 | 30 |
| HTTP `POST /api/verifications` (`httpEndToEnd`) | Client round-trip `endToEndHttpMs` (ms) | 23.64 | 29.31 | 29.18 | 34.78 |

---

## 5. Limitations, Ethics & Companion Deliverables

- **Limitations & Ethical Considerations:** Documented in [limitations.md](limitations.md) (single-party trusted setup boundary, same-OS-account secret boundary in `.local/`, synthetic-only data policy, linkability disclosure for persistent opaque credential IDs/commitments, and 90-day / 7-day data minimization).
- **Operational Runbooks:** See [setup.md](setup.md), [user-admin-guide.md](user-admin-guide.md), and [demo-runbook.md](demo-runbook.md) for 10–15 minute classroom walkthrough steps and role workflows.
