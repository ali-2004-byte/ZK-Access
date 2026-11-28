# Local development setup

This repository has two Express services, the UTC age policy, shared Ed25519 signing format, strict private/public request parsers, the Circom age circuit and Groth16 artifacts, and planning/test documents. Both processes open their own SQLite file under `.local/`, support login, cookie sessions, CSRF-protected writes, user management, and an append-only audit log. The issuer issues and revokes signed credentials and serves the authenticated status route; the app issues challenges and verifies submitted proofs. Browser pages now cover issuance, private credential import, proof generation, role-specific result views, rules, audit review, and exports. The complete browser journey still needs a live rehearsal.

## Prerequisites

- Node.js 24 and npm (the current scaffold was tested with Node.js 24.19.0 and npm 11.17.0).
- A terminal in the repository root. Docker is not required.

## Run

1. Install locked dependencies with `npm ci`.
2. Run `npm run local:setup` to generate the local issuer signing key, trusted app public key, app-to-issuer service token, and per-service audit identifier keys in ignored `.local/` files. Rerunning preserves them.
3. Run `npm run local:accounts` in an interactive terminal to choose separate app-admin and issuer-admin usernames and passwords. Usernames must be 3–32 ASCII letters or digits, optionally with `.`, `_`, or `-`, and cannot contain spaces. Password entry is masked and confirmed; both need at least 12 characters. Rerunning preserves existing accounts.
4. Run `npm test`.
5. Run `npm run zk:setup` to verify the checked-in proof artifacts against the circuit. On a first build, this command downloads and checks the official Circom 2.2.3 binary, then runs a local single-party ceremony. Run `npm run zk:check` for a synthetic valid/invalid proof check.
6. In one terminal, run `npm run start:app`.
7. In another terminal, run `npm run start:issuer`.
8. Check `http://127.0.0.1:3000/health` and `http://127.0.0.1:3001/health`.
9. Open `http://127.0.0.1:3001/`, sign in as issuer admin, issue a synthetic credential, and download its private JSON file.
10. Open `http://127.0.0.1:3000/`, sign in as an operator, import the private JSON file, and run the in-browser Groth16 proof workflow. The browser checks the artifact hashes, generates the proof locally without sending `birthDate` or `salt` to the app, and submits only public proof material with the session CSRF token. App admin and viewer accounts go to their own role pages after sign-in.

The services bind to loopback only. Set `APP_PORT` or `ISSUER_PORT` if those ports are occupied. The issuer and app run as separate processes with separate SQLite files, and only the issuer process loads the signing key and issuer-admin accounts.

## Contributor entry points

- Member A: app and issuer service contracts, SQLite data model, cookie sessions, authorization, audit and export.
- Member B: Circom circuit, Groth16 artifacts, browser proof inputs, verification, and fixtures.
- Member C: plain JavaScript browser workflow, dashboard, report view, and integration.
- Member D: threat model, misuse tests, performance measurements, packaging, and clean install rehearsal.

Existing policy code lives in `src/age-policy.mjs`, `src/issuer/birth-date.mjs`, `src/app/access-policy.mjs`, and `src/app/session-policy.mjs`. Shared signed-byte encoding is in `src/credential-signing.mjs`; the strict private file parser is in `src/credential-json.mjs` and documented in [the credential format](credential-format.md). The strict public request parser and signal-binding check are in `src/app/verification-request.mjs` and documented in [the verification contract](verification-contract.md). `npm test` checks age boundaries, issuer calendar validation and YYYYMMDD encoding, private/public JSON rejection cases, fixed Ed25519 byte/signature vectors, cross-role denials, session deadlines, and challenge issuance near session expiry.

Read the [implementation plan](implementation-plan.md), [work packages](work-packages.md), and [test matrix](test-matrix.md) before changing interfaces. The agreed role and output rules are in the implementation plan.
Use the [C4 demo runbook](demo-runbook.md) to rehearse the complete browser journey and collect redacted evidence.
