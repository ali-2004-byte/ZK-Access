# Data flow and threat model

This document maps the implemented data flows, trust boundaries, mitigations, and verification evidence for the local age-18 demonstrator (D1). Formal instructor or course sign-off remains external to this repository.

```mermaid
flowchart LR
  IA[Issuer-admin browser<br/>birth date and salt] -->|private issuance request| IS[Issuer service]
  IS -->|private credential JSON download| IA
  IA -->|manual file handoff| OB[Operator browser]
  OB -->|public credential, proof, signals| APP[App API]
  APP -->|authenticated ID and commitment status check| IS
  APP -->|Groth16 proof| VER[Verifier engine]
  APP -->|sessions, challenges, results, audit| ADB[(App SQLite)]
  IS -->|issuer users and credential status| IDB[(Issuer SQLite)]
  IS -->|Ed25519 signing| KEY[(Ignored issuer key)]
  APP -->|sanitized results and export| RB[Admin / operator / viewer browsers]
```

In the planned full flow, the issuer-admin browser and private file are inside the private-witness boundary. The app verifier receives only the six public credential fields, a proof, and four public signals. The app and issuer run as separate processes with separate databases and communicate through an authenticated loopback status request. The app's audit and result stores contain sanitized decision data. The local demo runs under one operating-system account unless the team configures stronger process isolation.

| Threat | Trust boundary and attack | Mitigation | Evidence and current state | Status |
| --- | --- | --- | --- | --- |
| T01 Forged credential | Operator submits a commitment without an issuer attestation. | Verify Ed25519 over the five domain-separated signed fields with the configured issuer public key before accepting a proof. | HTTP verifier rejects altered signed fields (`SIGNATURE_INVALID`) in `test/issuance-verification.test.mjs` and `test/credential-signing.test.mjs`. | Pass |
| T02 Chosen or invalid birth date | Prover changes the private date or uses a nonexistent calendar date. | Issuer validates the date and signs its Poseidon commitment; circuit proves the witness opens that commitment and meets the cutoff. | `test/issuer-date.test.mjs`, `test/age-policy.test.mjs`, `test/age18-truth-table.test.mjs`, `npm run zk:check`, and `npm run rehearse:d4`. | Pass |
| T03 Proof or challenge substitution | Attacker swaps commitment, cutoff, challenge hash, or request tag. | Check every public signal against signed metadata and the stored challenge; recompute request tag. | `test/verification-request.test.mjs`, `test/zk-contract.test.mjs`, and `test/issuance-verification.test.mjs` (`SIGNALS_MISMATCH`, other-session `CHALLENGE_NOT_FOUND`). | Pass |
| T04 Replay and concurrent use | Two submissions reuse one challenge or a used challenge survives restart. | Persist challenge state in SQLite; consume with the decision/audit record in one transaction, allowing only the agreed issuer-outage retry. | `test/issuance-verification.test.mjs` (atomic claim, concurrent race, replay, expiry, crash recovery) and `scripts/d4-rehearsal.mjs` (live dual-process restart + `'verifying'` recovery). | Pass |
| T05 Unauthorized role use | Viewer exports, operator changes rules, or app admin generates proofs. | Server-side permission check on every route, generic `AUTH_DENIED`, and redacted persistent `authz.denied` audit event. | `test/endpoint-authorization.test.mjs`, `test/report-export.test.mjs`, `test/rule-configuration.test.mjs`, `test/sessions-login.test.mjs`, `src/db/audit-store.mjs`, and `scripts/d4-rehearsal.mjs`. | Pass |
| T06 CSRF or session theft | Browser cookie is used for an unintended write or a stale login remains valid. | Strict SameSite/httpOnly cookie, CSRF token on writes, SQLite session rotation and expiry. | `test/sessions-login.test.mjs`, `test/app-policy.test.mjs`, and `test/browser-proving.test.mjs`. | Pass |
| T07 Malformed or oversized input | Duplicate keys change the meaning of a credential/request, or large/wrong-media input exhausts resources. | Uniform `rawJsonBody`/`strictJsonBody` middleware, duplicate-key parser, exact schemas, 4 KB private-file / 16 KB public-request / 1 KB status caps, audited `>64 KB`/`415`/`400` rejections, parameterized SQL. | `test/credential-json.test.mjs`, `test/verification-request.test.mjs`, `test/issuance-verification.test.mjs`, and `test/issuer-status.test.mjs`. | Pass |
| T08 Secret or private-data leakage | Birth date, salt, signature, commitment, key, token, or issuer response body enters logs or reports. | Private file stays in browsers, `.local/` files are ignored, audit context is allowlisted/HMAC-redacted, results/exports use allowlisted fields. | `test/browser-proving.test.mjs`, `test/contracts.test.mjs`, `test/report-export.test.mjs`, `test/issuance-verification.test.mjs`, and `scripts/d4-rehearsal.mjs`. | Pass |
| T09 Revocation bypass or issuer outage | App accepts a revoked credential or treats a broken status service as active. | Authenticated loopback status call after signature check; definitive revoked/unknown consume, infrastructure failure denies with `ISSUER_UNAVAILABLE` (`503`) and leaves challenge retryable. | `test/issuer-status.test.mjs`, `test/issuance-verification.test.mjs`, and `scripts/d4-rehearsal.mjs`. | Pass |
| T10 Audit tampering or silent purge | A decision is edited/deleted without trace. | Append-only audit events (`UPDATE`/`DELETE` triggers except guarded retention window), audited admin reads, scheduled retention purge (`retention.purged` per table). | `test/retention.test.mjs`, `test/sessions-login.test.mjs`, and `test/report-export.test.mjs`. | Pass |
| T11 Signing-key compromise | App or another local process reads the issuer private key. | Keep private key in ignored `.local/issuer/` or isolated `ZK_ACCESS_ROOT`, never expose through routes; separate OS identities and managed secrets are required beyond local demo mode. | `scripts/local-setup.mjs`, `npm run zk:check`, and `scripts/d4-rehearsal.mjs` (same-OS-account boundary documented in `docs/limitations.md`). | Pass (demo scope) |

All eleven threats (`T01`–`T11`) pass automated test and rehearsal checks in the integrated repository; see [test-matrix.md](test-matrix.md) and [final-report.md](final-report.md) for full run evidence.
