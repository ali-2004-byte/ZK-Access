# Evaluation cases and safe fixtures

Use synthetic dates and mock credentials only. This matrix records expected behavior already determined by the project owner. Each implemented test should capture its input description, expected result, actual result, evidence location, and pass/fail status, as required by the proposal. Do not put raw birth dates, salt, commitment values, or signatures in user-facing verifier output or exported reports; synthetic witness values may appear in restricted test fixtures.

## Age boundary cases (T1)

The server computes the age-18 cutoff from the current UTC date when it issues the challenge and stores the cutoff in that challenge row. The circuit must prove that the issuer-attested private birth date meets the stored cutoff. The expected results below assume a valid issuer credential and an unused, unexpired challenge. The server clock must be injectable for fixed-date tests.

| Case | Synthetic birth date | Challenge issue date (UTC) | Expected decision | Actual result | Evidence | Status |
| --- | --- | --- | --- | --- | --- | --- |
| AGE-01 | 2008-11-09 | 2026-11-09 | Allow | Proof generated and verified (`true`) | `test/age18-truth-table.test.mjs`, `test/age-policy.test.mjs` | Pass |
| AGE-02 | 2008-11-10 | 2026-11-09 | Deny | Witness generation rejected (line 27 `LessEqThan`) | `test/age18-truth-table.test.mjs`, `scripts/zk-check.mjs` | Pass |
| AGE-03 | 2008-11-08 | 2026-11-09 | Allow | Proof generated and verified (`true`) | `test/age18-truth-table.test.mjs` | Pass |
| AGE-04 | 2008-02-29 | 2026-02-28 | Deny | Witness generation rejected (line 27 `LessEqThan`) | `test/age18-truth-table.test.mjs`, `test/age-policy.test.mjs` | Pass |
| AGE-05 | 2008-02-29 | 2026-03-01 | Allow | Proof generated and verified (`true`) | `test/age18-truth-table.test.mjs`, `test/age-policy.test.mjs` | Pass |
| AGE-06 | 2006-02-28 | 2024-02-29 | Allow | Proof generated and verified (`true`) | `test/age18-truth-table.test.mjs`, `test/age-policy.test.mjs` | Pass |
| AGE-07 | 2006-03-01 | 2024-02-29 | Deny | Witness generation rejected (line 27 `LessEqThan`) | `test/age18-truth-table.test.mjs` | Pass |

Tests should also reject impossible dates, malformed encodings, out-of-range field values, and a witness that opens a different commitment. Exact API error codes remain an interface decision; a failed signature/proof verification consumes its challenge under the agreed rule below.

## Issuer and credential misuse (T1 and T-final)

| Case | Expected behavior | Actual result | Evidence | Status |
| --- | --- | --- | --- | --- |
| CRED-01 | Valid issuer signature, valid credential: continue to proof verification. | Verified `PROOF_VALID` after Ed25519 signature check and active status. | `test/issuance-verification.test.mjs`, `scripts/d4-rehearsal.mjs` | Pass |
| CRED-02 | Changed credential ID, commitment, issue/expiry time, or issuer name after signing: deny. | Signature fails (`SIGNATURE_INVALID`); altered fields fail Ed25519 verification vector. | `test/issuance-verification.test.mjs`, `test/credential-signing.test.mjs` | Pass |
| CRED-03 | Forged signature or unknown issuer key: deny without leaking signature or commitment. | Denied with `SIGNATURE_INVALID`; stored results, audit rows, and exports omit signature/commitment. | `test/issuance-verification.test.mjs`, `test/report-export.test.mjs` | Pass |
| CRED-04 | Credential older than its 90-day validity period: deny and report expiry status `expired`. | Denied with `CREDENTIAL_EXPIRED` and `credentialExpiryStatus: 'expired'`. | `test/issuance-verification.test.mjs` | Pass |
| CRED-05 | User-supplied birth date inconsistent with issuer-signed commitment: proof must fail. | Circuit/witness verification rejects mismatched birth date or commitment. | `test/age18-truth-table.test.mjs`, `test/issuance-verification.test.mjs` | Pass |
| CRED-06 | Issuer marks credential revoked: verifier denies safely without private fields. | Issuer revokes via `/api/credentials/:id/revoke`; verifier denies with `CREDENTIAL_REVOKED`. | `test/issuance-verification.test.mjs`, `scripts/d4-rehearsal.mjs` | Pass |
| CRED-07 | Issuer issuance record contains only ID, commitment, signature, timestamps, admin ID, status. | DB schema/row inspection confirms no `birthDate`, `salt`, or raw body is stored. | `test/issuance-verification.test.mjs` | Pass |
| CRED-08 | Valid synthetic witness at cutoff: Groth16 verifies with exact public signal order. | Verified against committed key with `[requestTag, commitment, cutoff, challengeHash]`. | `test/age18-truth-table.test.mjs`, `scripts/zk-check.mjs` | Pass |
| CRED-09 | Birth date after cutoff or wrong salt: witness/proof generation fails. | Witness generation fails at `Age18_76` line 27 (`LessEqThan`) or commitment check. | `test/age18-truth-table.test.mjs`, `scripts/zk-check.mjs`, `scripts/d4-rehearsal.mjs` | Pass |
| CRED-10 | Mutate public cutoff or challengeHash after proving: Groth16 verification fails. | Mutated public signals fail verification (`SIGNALS_MISMATCH` / verifier rejection). | `test/age18-truth-table.test.mjs`, `test/issuance-verification.test.mjs` | Pass |
| CRED-11 | Signed-byte vector uses `ZKACCESS-CRED-V1` + 5 big-endian lengths + UTF-8; Ed25519 verifies. | Fixed Ed25519 vector verifies; absent/extra/noncanonical fields throw. | `test/credential-signing.test.mjs` | Pass |
| CRED-12 | Reject duplicate/missing/extra/wrongly typed keys, bad dates, out-of-field salt, and >4 KB files (`POST /api/credentials` >512 B audited). | Rejected (`MALFORMED_INPUT`, `PAYLOAD_TOO_LARGE`, `UNSUPPORTED_MEDIA_TYPE`) and audited. | `test/credential-json.test.mjs`, `test/issuance-verification.test.mjs` | Pass |
| CRED-13 | Private JSON stays in browsers; birth date/salt absent from issuer, app requests, logs, exports. | Confirmed across browser workflow, DB tables, and sanitized CSV/JSON exports. | `test/browser-proving.test.mjs`, `test/issuance-verification.test.mjs`, `scripts/d4-rehearsal.mjs` | Pass |
| CRED-14 | Public request <=16 KB (and Express >64 KB/415 audited), strict signals, recomputed tag, `birthDate`/`salt` rejected. | Early rejections return `PRIVATE_FIELD_SUBMITTED`/`PAYLOAD_TOO_LARGE`/`UNSUPPORTED_MEDIA_TYPE`/`MALFORMED_INPUT` and audit without consuming challenge. | `test/verification-request.test.mjs`, `test/issuance-verification.test.mjs` | Pass |
| CRED-15 | Local setup preserves private key/token, matches app public key, and keeps `.local/` out of Git. | `npm run local:setup` idempotent; `git status --short` confirms `.local/` ignored. | `scripts/local-setup.mjs`, `.gitignore`, `scripts/d4-rehearsal.mjs` | Pass |
| CRED-16 | Authenticated loopback status POST sends ID + commitment; `active`/`revoked`/`unknown` only; failures -> `ISSUER_UNAVAILABLE`; 1 KB / 415 enforced. | Tested valid, unknown, token mismatch, >1 KB `PAYLOAD_TOO_LARGE`, `415`, timeout, and malformed body fail-closed paths. | `test/issuer-status.test.mjs`, `test/issuance-verification.test.mjs` | Pass |

## Challenge and replay (T2 and T-final)

| Case | Expected behavior | Actual result | Evidence | Status |
| --- | --- | --- | --- | --- |
| REPLAY-01 | First valid use of bound, unexpired challenge records one decision and consumes atomically. | Returns `allow` (`PROOF_VALID`) and marks challenge `used` in one SQLite transaction. | `test/issuance-verification.test.mjs`, `scripts/d4-rehearsal.mjs` | Pass |
| REPLAY-02 | Repeat of a used challenge denies with nonce status `replayed`. | Returns `deny`, `CHALLENGE_REPLAYED`, `nonceStatus: 'replayed'`. | `test/issuance-verification.test.mjs`, `scripts/d4-rehearsal.mjs` | Pass |
| REPLAY-03 | Expired challenge denies with nonce status `expired`. | Returns `deny`, `CHALLENGE_EXPIRED`, `nonceStatus: 'expired'`, state `expired`. | `test/issuance-verification.test.mjs` | Pass |
| REPLAY-04 | Challenge from another session or credential ID denies. | Returns `404` `CHALLENGE_NOT_FOUND`, audited as `verification.rejected`, challenge stays `issued`. | `test/issuance-verification.test.mjs` | Pass |
| REPLAY-05 | Concurrent submissions with the same challenge allow at most once. | Exactly 1 `PROOF_VALID` (`allow`) and all racing duplicates get `CHALLENGE_REPLAYED`. | `test/issuance-verification.test.mjs` | Pass |
| REPLAY-06 | Restart with unused, unexpired challenge remains valid until expiry. | Challenge remains `issued` across process restart and succeeds with `PROOF_VALID`. | `test/issuance-verification.test.mjs`, `scripts/d4-rehearsal.mjs` | Pass |
| REPLAY-07 | Restart with used challenge remains rejected. | Replay after process restart returns `CHALLENGE_REPLAYED`. | `scripts/d4-rehearsal.mjs` | Pass |
| REPLAY-08 | Bad signature or invalid proof after early checks consumes challenge atomically with safe failure reason. | `SIGNATURE_INVALID`, `SIGNALS_MISMATCH`, and `PROOF_INVALID` consume challenge (`consumesChallenge: true`). | `test/issuance-verification.test.mjs`, `test/contracts.test.mjs`, `scripts/d4-rehearsal.mjs` | Pass |
| REPLAY-09 | Unauthenticated, bad CSRF, malformed/oversized (>16 KB / >64 KB / 415), or wrong-session-binding request leaves challenge unused. | All rejected pre-claim, audited once, and challenge stays `issued`. | `test/issuance-verification.test.mjs`, `test/endpoint-authorization.test.mjs` | Pass |
| REPLAY-10 | Store only a nonce hash in challenge row; never persist raw nonce in DB, audit, or output. | Challenge table stores truncated 248-bit SHA-256 hash in `challenges.challenge_hash`; no raw nonce in DB, audit, or export. | `src/db/app-records.mjs`, `src/zk/challenge-hash.mjs`, `test/issuance-verification.test.mjs` | Pass |
| REPLAY-11 | Challenge crossing UTC midnight keeps issue-day cutoff until 5-minute expiry. | Verified proof succeeds next UTC day using stored issue-day cutoff. | `test/issuance-verification.test.mjs` | Pass |
| REPLAY-12 | Issuer status unavailable after valid signature returns `503` `ISSUER_UNAVAILABLE` and leaves challenge retryable. | Challenge recovers to `issued` on `503`, succeeds on retry once issuer returns. | `test/issuance-verification.test.mjs` | Pass |
| REPLAY-13 | Issuer definitive `revoked`/`unknown` status denies and consumes challenge atomically. | Returns `CREDENTIAL_REVOKED` / `CREDENTIAL_UNKNOWN` and transitions challenge to `used`. | `test/issuance-verification.test.mjs`, `scripts/d4-rehearsal.mjs` | Pass |

The challenge lifetime defaults to five minutes from the rules table. Signature failures, `SIGNALS_MISMATCH`, definitive issuer revoked/unknown statuses, and proof verification consume the challenge with the decision transaction. An issuer timeout, connection error, or unexpected response is the agreed exception: it fails closed (`503`) and leaves the challenge retryable until expiry. Authentication, CSRF, malformed/oversized/unsupported-media input, and wrong-session-binding rejections happen earlier and do not consume it. Challenge issuance is rate limited (`10/min` per operator account).

## Performance and security evidence (T3, T4, T-final)

| Area | Verification target | Observed result & evidence | Status |
| --- | --- | --- | --- |
| T3 Performance | Proof size, proof generation, verification, and end-to-end HTTP decision latency on `Node v24.14.1` (`2` warmups, `10` samples each) | Pure-crypto median: prove `799.66 ms`, verify `23.78 ms`, proof `724 B`; HTTP `POST /api/verifications` median: server `decisionLatencyMs` `24.50 ms`, client `endToEndHttpMs` `29.31 ms` ([performance.md](performance.md), [zk-benchmark-results.json](benchmarks/zk-benchmark-results.json)). | Pass |
| T4 Threats & Access | Role matrix, viewer measurement projection & export denial (`AUTH_DENIED`), `rules.changed` confirmation (`409`), CSV formula neutralization, audit immutability & retention windows (90d/90d/7d/90d) | Verified in `test/endpoint-authorization.test.mjs`, `test/contracts.test.mjs`, `test/report-export.test.mjs`, `test/rule-configuration.test.mjs`, `test/retention.test.mjs`, and [threat-model.md](threat-model.md). | Pass |
| T4 Auth & Sessions | Separate app/issuer SQLite accounts, scrypt records, idempotent bootstrap, dummy hash verification, 5-failure backoff lockouts, SQLite sessions across restart (30m idle / 8h total, `httpOnly`, `SameSite=Strict`) | Verified in `test/account-store.test.mjs`, `test/auth-bootstrap.test.mjs`, `test/login-limiter.test.mjs`, and `test/sessions-login.test.mjs`. | Pass |
| T-final Integration | Full dual-process lifecycle (`issuer` + `app` with `ZK_ACCESS_ROOT` in `os.tmpdir()`): issue -> allow -> replay -> minor reject -> revoke -> viewer denied -> rule confirm/restore -> CSV export -> crash/restart recovery | Passed end-to-end via `npm run rehearse:d4` (`11.62 s`); full test suite `99/99` pass (`0` fail) via `npm test` and Groth16 check via `npm run zk:check`. | Pass |
