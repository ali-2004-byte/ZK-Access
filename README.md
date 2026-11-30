# ZK Access

Privacy-Preserving Eligibility Proof is a local demonstrator implementing an age-18 zero-knowledge access workflow with a separate local mock issuer, browser Groth16 proof generation (Circom / `snarkjs`), and Node.js / Express / SQLite services with cookie sessions, CSRF protection, and append-only audit logs.

See the [final PDF report](docs/ZK_Access_Final_Report.pdf) (reproducible Typst source in [`docs/report/`](docs/report/zk-access-report.typ)), [user and admin guide](docs/user-admin-guide.md), [local setup guide](docs/setup.md), [final report](docs/final-report.md), [API contract](docs/api-contract.md), [test matrix](docs/test-matrix.md), [threat model](docs/threat-model.md), [performance report](docs/performance.md), and [demo runbook](docs/demo-runbook.md).

Follow the [local setup guide](docs/setup.md) or [user and admin guide](docs/user-admin-guide.md) to generate `.local/` secrets, bootstrap accounts, start both services, and verify artifacts. Run `npm test`, `npm run zk:check`, `npm run zk:bench`, and `npm run rehearse:d4` (tested on Node.js `v24.14.1`).
