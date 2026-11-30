// ZK Access — Final Implementation, Security & Evaluation Report
// Compiles reproducibly with: typst compile docs/report/zk-access-report.typ docs/ZK_Access_Final_Report.pdf

#let navy = rgb("#0D2438")
#let teal = rgb("#0B7A8C")
#let ice = rgb("#EEF6F8")
#let slate = rgb("#334155")
#let muted = rgb("#64748B")
#let border = rgb("#CBD5E1")
#let allow_fg = rgb("#1B7A4B")
#let allow_bg = rgb("#ECFDF5")
#let deny_fg = rgb("#A82835")
#let deny_bg = rgb("#FDECEF")
#let warn_fg = rgb("#92400E")
#let warn_bg = rgb("#FEF3C7")

#set document(
  title: "ZK Access: Privacy-Preserving Eligibility Proof — Final Report",
  author: ("Muhammad Abdullah", "Sheraz Malik", "Ali Hassan", "Abdullah Mushtaq"),
  date: datetime(year: 2026, month: 11, day: 30),
  keywords: ("Zero-Knowledge Proof", "Groth16", "Circom", "Ed25519", "Replay Protection", "Information Security"),
)

#set page(
  paper: "us-letter",
  margin: (top: 0.92in, bottom: 0.88in, left: 0.88in, right: 0.88in),
  header: context {
    if counter(page).get().first() > 1 [
      #set text(size: 8.5pt, fill: muted, font: "Segoe UI")
      #grid(
        columns: (1fr, auto),
        align: (left, right),
        [ZK Access · Proposal 19 (Class 2, Group 4)],
        [Verified Build #raw("04d209e")],
      )
      #v(-6pt)
      #line(length: 100%, stroke: 0.6pt + border)
    ]
  },
  footer: context {
    if counter(page).get().first() > 1 [
      #line(length: 100%, stroke: 0.6pt + border)
      #v(-4pt)
      #set text(size: 8.5pt, fill: muted, font: "Segoe UI")
      #grid(
        columns: (1fr, auto),
        align: (left, right),
        [Privacy-Preserving Eligibility Proof — Implementation & Evaluation Report],
        [Page #counter(page).display("1 of 1", both: true)],
      )
    ]
  },
)

#set text(
  font: ("Segoe UI", "Arial"),
  size: 10pt,
  fill: rgb("#1E293B"),
  lang: "en",
)
#set smartquote(enabled: true)

#set par(
  justify: false,
  leading: 0.56em,
  spacing: 0.72em,
)

#set heading(numbering: "1.1")

#show heading.where(level: 1): it => {
  v(0.75em)
  block(breakable: false, sticky: true)[
    #set text(size: 14.5pt, weight: "bold", fill: navy)
    #if it.numbering != none [
      #text(fill: teal)[#counter(heading).display() ]
    ]
    #it.body
    #v(2pt)
    #line(length: 100%, stroke: 1.2pt + teal)
  ]
  v(0.35em)
}

#show heading.where(level: 2): it => {
  v(0.55em)
  block(breakable: false, sticky: true)[
    #set text(size: 11.5pt, weight: "bold", fill: navy)
    #if it.numbering != none [
      #text(fill: teal)[#counter(heading).display() ]
    ]
    #it.body
  ]
  v(0.2em)
}

#show heading.where(level: 3): it => {
  v(0.35em)
  block(breakable: false, sticky: true)[
    #set text(size: 10.2pt, weight: "bold", fill: slate)
    #it.body
  ]
  v(0.12em)
}

#show raw.where(block: false): it => box(
  fill: rgb("#F1F5F9"),
  inset: (x: 3.5pt, y: 1pt),
  outset: (y: 1.5pt),
  radius: 2.5pt,
  text(font: "Consolas", size: 8.8pt, fill: navy, it.text),
)

#show raw.where(block: true): it => block(
  width: 100%,
  breakable: false,
  fill: rgb("#F8FAFC"),
  stroke: 0.8pt + border,
  inset: 9pt,
  radius: 5pt,
  text(font: "Consolas", size: 8.7pt, fill: navy, it.text),
)

#show table: it => {
  show raw.where(block: false): r => text(font: "Consolas", size: 8.1pt, fill: navy, r.text)
  block(breakable: true, width: 100%, it)
}
#set table(
  stroke: 0.55pt + border,
  inset: (x: 5.5pt, y: 4.5pt),
  fill: (x, y) => if y == 0 { navy } else if calc.odd(y) { rgb("#FFFFFF") } else { rgb("#F8FAFC") },
)
#show table.cell.where(y: 0): set text(fill: white, weight: "bold", size: 8.8pt)
#show table.cell: set text(size: 8.6pt)

#let callout(title, bg: ice, accent: teal, title_color: navy, body) = block(
  width: 100%,
  breakable: false,
  fill: bg,
  stroke: (left: 3pt + accent, rest: 0.6pt + border),
  inset: (x: 10pt, y: 8pt),
  radius: (right: 4pt),
)[
  #text(weight: "bold", size: 9.5pt, fill: title_color)[#title]
  #v(2pt)
  #set text(size: 9.3pt, fill: rgb("#1E293B"))
  #body
]

#let badge(label, fg: allow_fg, bg: allow_bg) = box(
  fill: bg,
  stroke: 0.5pt + fg,
  inset: (x: 5pt, y: 1.5pt),
  radius: 3pt,
  text(size: 8pt, weight: "bold", fill: fg, label),
)

#let framed_shot(path, caption, width: 100%, height: auto) = figure(
  block(
    breakable: false,
    stroke: 0.8pt + border,
    radius: 4pt,
    clip: true,
    fill: white,
    image(path, width: width, height: height),
  ),
  caption: text(size: 8.6pt, fill: slate, caption),
)

// ============================================================================
// COVER PAGE
// ============================================================================
#v(0.04in)
#line(length: 100%, stroke: 3.5pt + navy)
#v(4pt)
#text(size: 9pt, weight: "bold", fill: teal, tracking: 0.8pt)[INFORMATION SECURITY PROJECT · PROPOSAL 19 · CLASS 2, GROUP 4]
#v(3pt)
#text(size: 23pt, weight: "bold", fill: navy)[ZK Access: Privacy-Preserving Eligibility Proof]
#v(2pt)
#text(size: 11.5pt, fill: slate)[Final Architecture, Security Hardening, Browser Verification & Evaluation Report]
#v(8pt)

#grid(
  columns: (1fr, 1fr, 1fr, 1fr),
  gutter: 8pt,
  block(fill: ice, stroke: 0.6pt + border, radius: 4pt, inset: 6pt, width: 100%)[
    #text(size: 7.4pt, weight: "bold", fill: teal)[AUTOMATED TESTS]\
    #text(size: 13pt, weight: "bold", fill: navy)[100 / 100]\
    #text(size: 7.6pt, fill: slate)[0 failures · 100% pass]
  ],
  block(fill: ice, stroke: 0.6pt + border, radius: 4pt, inset: 6pt, width: 100%)[
    #text(size: 7.4pt, weight: "bold", fill: teal)[PLAYWRIGHT CHROMIUM]\
    #text(size: 13pt, weight: "bold", fill: navy)[15 / 15]\
    #text(size: 7.6pt, fill: slate)[Health 100 · 0 err]
  ],
  block(fill: ice, stroke: 0.6pt + border, radius: 4pt, inset: 6pt, width: 100%)[
    #text(size: 7.4pt, weight: "bold", fill: teal)[D4 DUAL-SERVICE RUN]\
    #text(size: 13pt, weight: "bold", fill: navy)[15 / 15]\
    #text(size: 7.6pt, fill: slate)[Crash recovery verified]
  ],
  block(fill: ice, stroke: 0.6pt + border, radius: 4pt, inset: 6pt, width: 100%)[
    #text(size: 7.4pt, weight: "bold", fill: teal)[GROTH16 PAYLOAD]\
    #text(size: 13pt, weight: "bold", fill: navy)[724 B]\
    #text(size: 7.6pt, fill: slate)[24.5 ms server decision]
  ],
)

#v(8pt)

#callout("Executive Summary", bg: rgb("#F8FAFC"), accent: navy)[
  ZK Access is a two-service local web application enabling an authenticated operator to prove a credential holder meets a configurable minimum age (default 18, range 13–25) without disclosing `birthDate` or `salt` to the verifier. A separate mock issuer validates synthetic dates, commits via Poseidon, signs five metadata fields with Ed25519, and returns a private JSON credential (`<= 4 KB`) held strictly in the browser witness boundary.

  During verification, the operator browser checks committed artifact SHA-256 hashes, computes a WebAssembly Groth16 proof bound to a single-use five-minute challenge, and submits only public fields, four signals, and a ~724-byte proof. Verified baseline `04d209e` passes all 18 work packages (`A1–D5`), `100/100` automated tests, the isolated `ZK_ACCESS_ROOT` dual-service crash-recovery rehearsal (`15/15`), and live Chromium E2E QA (`15/15`, zero console/HTTP errors).
]

#v(8pt)

#block(breakable: false)[
  #text(size: 9.8pt, weight: "bold", fill: navy)[Team Members & Git-Verified Role Attribution]
  #v(3pt)
  #table(
    columns: (1.15fr, 0.65fr, 0.92fr, 2.78fr),
    inset: (x: 4.5pt, y: 2.8pt),
    [Team Member], [Student ID], [Role], [Reconstructed Work & Git Provenance],
    [Abdullah Mushtaq], [`23L-0892`], [Member A], [API contracts, RBAC, scrypt/cookie sessions, issuer & verification routes, audit & retention (`PR #1–#7`).],
    [Muhammad Abdullah], [`23L-0505`], [Member B], [Age-18 truth table, ZK contract tests, WASM `prover-client.mjs`, artifact checks & benchmarks (`dd7fecb`–`fe0dead`).],
    [Ali Hassan], [`23L-0690`], [Lead + Member C], [System design, coordination, multi-role groundwork (`8f7cc57`–`f532738`), role UIs & demo (`351dd8e`–`7ea9634`).],
    [Sheraz Malik], [`23L-0572`], [Member D], [Threat/test matrices, HTTP parser & security checks, `d4-rehearsal`, Chromium QA & final report (`cef7909`–`bb0fd85`).],
  )
  #v(4pt)
  #table(
    columns: (1.15fr, 2.6fr),
    inset: (x: 4.5pt, y: 2.8pt),
    [Parameter], [Verified Submission Value],
    [Verified Code Baseline], [November 30, 2026 · Code/QA Baseline `04d209e369d9af36ce6cf72a4707a842d384a051`],
    [Runtime Stack], [Node.js `v24.14.1` (`win32/x64`), Express 5, built-in `node:sqlite` (`WAL`), Circom `2.2.3`, `snarkjs` `0.7.6`],
    [Scope & External Grading], [Approved Proposal `FR-1` – `FR-6` & `T01` – `T11` (synthetic data); instructor rubric grading external via live runbook],
  )
]

#pagebreak()

// ============================================================================
// TABLE OF CONTENTS
// ============================================================================
#outline(
  title: text(size: 15pt, weight: "bold", fill: navy)[Contents],
  indent: 1.4em,
  depth: 2,
)
#v(10pt)
#callout("Document Navigation & Verification Integrity", bg: ice, accent: teal)[
  Every metric, latency percentile, reason code, schema cap, and file path reported in this document reflects direct execution against submission commit `04d209e`. Historical metrics from the earlier November 28 classroom demonstration CSV are explicitly labeled where contrasted so development baselines and final release verification remain strictly separated.
]

#pagebreak()

// ============================================================================
// SECTION 1: PROBLEM STATEMENT, PROCESS & WORK PACKAGES
// ============================================================================
= Problem Statement, Scope & Engineering Process

Conventional age-verification portals force service providers to inspect, log, or transmit raw dates of birth during every eligibility check. Even when those portals intend to check a simple threshold ("at least 18 years old today"), mishandling birth dates exposes persistent personally identifiable information (PII), expands breach impact, and couples policy changes directly to raw identity storage.

*ZK Access* separates attestation from verification across two independent loopback services so a verifier learns only one fact per request: *a valid issuer-attested credential holder satisfied the age rule configured for that request*. Production public identity vetting, multi-party trusted setups, and internet-facing deployment sit outside this classroom demonstrator scope.

== How We Built the Project (Git-Verified Ownership)

Rather than coding UI screens against ad-hoc endpoints, the team established shared system contracts upfront and executed across coordinated workstreams verified in Git history:

1. *System Design, Work Division & Initial Groundwork (`Ali Hassan`, `8797e01` – `f532738`):* Authored initial architecture, implementation plan, and work-package split; scaffolded `circuits/age18.circom`, Circom `2.2.3` ceremony scripts, core date/Poseidon/challenge-hash utilities, signed credential format (`ZKACCESS-CRED-V1`), status contract, and initial account-store/login-limiter foundation so all four tracks could build in parallel.
2. *Backend, Identity & Persistence (`Abdullah Mushtaq` — `Member A`, `A1–A5`, PRs `#1`–`#7`):* Implemented stable API error/result/audit contracts (`src/contracts/`), server-side RBAC middleware (`AUTH_DENIED`), SQLite `HttpOnly; SameSite=Strict` sessions + CSRF checks, issuer issuance/revocation handlers, atomic challenge claiming + Groth16 verifier wiring, versioned rule configuration (`13–25` with `409` confirmation), append-only audit triggers, retention purges, and sanitized CSV/JSON export.
3. *Circuit Verification, Browser Proving & Benchmarks (`Muhammad Abdullah` — `Member B`, `B1–B4`, `dd7fecb` – `fe0dead`):* Built synthetic `AGE-01..07` boundary and leap-day truth-table suites (`test/age18-truth-table.test.mjs`), validated public-signal and private-field bindings (`verification-request.test.mjs`), implemented in-browser WebAssembly proving (`prover-client.mjs`) with SHA-256 artifact digest verification (`src/zk/artifacts.mjs`), and created `scripts/zk-benchmark.mjs`.
4. *Browser Interfaces & Demo Integration (`Ali Hassan` — `Member C`, `C1–C4`, `351dd8e` – `7ea9634`):* Built the four role-scoped plain-JavaScript dashboards (`operator`, `admin`, `viewer`, and issuer `:3001`), replay/filter/hint UI workflows, pagination hardening (`ui-common.mjs`, `page-window.mjs`), CLI admin prompt fixes, `docs/demo-runbook.md`, and V1 draft report.
5. *Security Hardening, Threat/Test Matrices & Final QA (`Sheraz Malik` — `Member D`, `D1–D5`, `cef7909` – `bb0fd85`):* Completed the `T01–T11` threat model and `T1–T4` / `T-final` test matrix, hardened strict raw JSON body parsing (`rawJsonBody` / `strictJsonBody`) so `415`/`413`/`400` rejections audit safely, added `ZK_ACCESS_ROOT` isolation and `scripts/d4-rehearsal.mjs`, extended `zk-benchmark` with loopback HTTP end-to-end latency, ran static Sonar/CodeRabbit review + Playwright Chromium E2E QA (`15/15`, fixing `/favicon.ico` in `04d209e`), and authored the final submission report.

== Functional Requirement Traceability (`FR-1` – `FR-6`)

All 18 engineering work packages (`18 / 18`) and all six approved proposal requirements are implemented and covered by repeatable automated assertions.

#table(
  columns: (0.85fr, 1.55fr, 1.55fr, 1.45fr),
  table.header([Req.], [Proposal Capability], [Primary Implementation Modules], [Verification Evidence]),
  [`FR-1`], [Issuer setup: validate calendar DOB & salt, sign 5 metadata fields with Ed25519, download 9-field JSON (`<= 4 KB`), store zero PII.], [`src/issuer/server.mjs`, `src/issuer/issuance-handlers.mjs`, `src/credential-signing.mjs`, `src/db/issuer-records.mjs`], [`test/issuer-date.test.mjs`, `test/credential-signing.test.mjs`, `test/issuance-verification.test.mjs`],
  [`FR-2`], [Circuit & policy binding: prove private `birthDate <= cutoff` & Poseidon opening linked to `challengeHash` via `requestTag`.], [`circuits/age18.circom`, `src/age-policy.mjs`, `src/zk/poseidon.mjs`, `src/zk/challenge-hash.mjs`], [`test/age18-truth-table.test.mjs`, `test/age-policy.test.mjs`, `scripts/zk-check.mjs`],
  [`FR-3`], [Browser proving: check committed WASM/zkey SHA-256 digests, solve witness in browser, drop `birthDate`/`salt` before HTTP POST.], [`src/app/public/prover-client.mjs`, `src/app/browser-assets.mjs`, `src/app/public/operator.html`], [`test/browser-proving.test.mjs`, Chromium wire inspection (`QA-05`)],
  [`FR-4`], [Verifier engine: strict body limits (`<= 16 KB`), signal check, Ed25519 check, expiry, loopback status (`2s` timeout), Groth16 verify.], [`src/app/verification-handlers.mjs`, `src/app/proof-engine.mjs`, `src/app/issuer-status-client.mjs`, `src/http/json-body.mjs`], [`test/verification-request.test.mjs`, `test/issuer-status.test.mjs`, `scripts/d4-rehearsal.mjs`],
  [`FR-5`], [Replay & race defense: truncated 248-bit SHA-256 challenge hashes, atomic `issued -> verifying -> used`, `503` retryability, `10/min` cap.], [`src/app/challenge-handlers.mjs`, `src/db/app-records.mjs`, `src/contracts/verification-result.mjs`], [`test/issuance-verification.test.mjs` (race, expiry, crash), `scripts/d4-rehearsal.mjs`],
  [`FR-6`], [Dashboard & governance: role-guarded history, rule versioning (`13–25`) with high-impact `409` confirmation, audit log, 90d/7d purge, sanitized CSV/JSON.], [`src/app/result-handlers.mjs`, `src/app/rule-handlers.mjs`, `src/db/audit-store.mjs`, `src/db/retention.mjs`], [`test/endpoint-authorization.test.mjs`, `test/rule-configuration.test.mjs`, `test/report-export.test.mjs`, `test/retention.test.mjs`],
)

// ============================================================================
// SECTION 2: ARCHITECTURE, TRUST BOUNDARIES & RBAC
// ============================================================================
= Architecture, Trust Boundaries & Access Control

ZK Access implements a five-layer architecture split cleanly across two Node.js 24 processes (`app` and `issuer`) and three strict trust boundaries. @fig-arch maps every data path from private credential generation down to SQLite persistence.

#figure(
  block(
    breakable: false,
    stroke: 0.8pt + border,
    radius: 4pt,
    inset: 6pt,
    fill: white,
    image("assets/architecture-trust-boundaries.svg", width: 100%),
  ),
  caption: text(size: 8.8pt, fill: slate)[Data flow and trust boundaries across the private-witness browser zone, loopback Node services, and SQLite storage. The verifier service never receives `birthDate` or `salt`.],
) <fig-arch>

== Architectural Layers

- *Browser interface (`src/app/public/`, `src/issuer/public/`):* Zero-framework plain HTML/CSS/ESM modules. The operator browser fetches `/assets/zk/age18.wasm` and `/assets/zk/age18_final.zkey`, computes WebCrypto SHA-256 hashes against `zk/artifacts/manifest.json`, and aborts proving on any integrity mismatch.
- *HTTP & authorization layer (`src/http/`, `src/app/`, `src/issuer/`):* Shared `rawJsonBody` and `strictJsonBody` parsers reject malformed UTF-8, duplicate object keys (`credential-json.mjs`), unsupported media types (`415`), and oversized payloads (`413` / `>16 KB` / `>64 KB`), recording audited security events before dropping invalid requests. Cookie sessions use `HttpOnly; SameSite=Strict`, rotate session IDs on login, expire after 30 minutes inactive or 8 hours total, and enforce per-session CSRF tokens on every state-changing write.
- *Security engine (`circuits/age18.circom`, `src/app/proof-engine.mjs`, `src/credential-signing.mjs`, `src/age-policy.mjs`):* Isolates Groth16 verification (`age18-groth16-v1`), canonical `ZKACCESS-CRED-V1` Ed25519 signature checks, and pure UTC calendar cutoff math (`YYYYMMDD`) from Express transport concerns.
- *Persistence & audit layer (`src/db/`):* Two independent `node:sqlite` databases (`.local/app/app.sqlite` and `.local/issuer/issuer.sqlite` or `ZK_ACCESS_ROOT`) persist scrypt password records (`N`, `r`, `p` bounded + dummy hash timing equalization), persistent IP/username backoff lockouts (`5` failures), challenge hashes, versioned rules, sanitized decisions, and append-only `audit_events` guarded by SQLite triggers (`BEFORE UPDATE` / `BEFORE DELETE` unless guarded inside `retention_guard`).

== Server-Enforced Role Matrix

Permissions are resolved exclusively server-side via `mayUseAppAction` and `mayUseIssuerAction` from the SQLite session record. Direct API or URL access outside a role’s scope returns `403 AUTH_DENIED` with no timing or PII leakage and writes a redacted `authz.denied` audit entry.

#block(breakable: false)[
#table(
  columns: (1fr, 1.35fr, 1.35fr, 0.9fr, 1.1fr),
  [Role (Service)], [Permitted Actions], [Explicitly Denied Actions], [Timing Access], [Live Enforcement],
  [`issuer_admin` (`:3001`)], [Issue 9-field private JSON; revoke credentials; list metadata; manage issuer users & audit.], [Generate ZK proofs; verify challenges; alter app age rules or view app results.], [None], [`403` / cookie ignored on `:3000`],
  [`admin` (`:3000`)], [Manage app users; configure age rule (`13–25`) & challenge TTL; inspect audit log; view & export results.], [Generate proofs or submit `POST /api/verifications`; manage issuer credentials.], [Full (`prove`, `verify`, `decision`)], [Rule lower / TTL raise triggers `409` confirm],
  [`operator` (`:3000`)], [Request challenges; generate & submit browser Groth16 proofs; view/filter history; export sanitized CSV/JSON.], [Edit rules; view audit log; manage app users; issue or revoke credentials.], [Full (`prove`, `verify`, `decision`)], [Confirmed via `POST /api/rules` `403` tests],
  [`viewer` (`:3000`)], [Read paginated sanitized decision history and summary counts.], [Export CSV/JSON; request challenges; submit proofs; change rules; read audit log.], [Redacted (`null` / omitted)], [`GET /api/reports/export` -> `403 AUTH_DENIED`],
)
]

// ============================================================================
// SECTION 3: CRYPTOGRAPHIC PROTOCOL & LIFECYCLE
// ============================================================================
= Cryptographic Design & Replay Protection

== Credential Binding & Circuit Statement

Rather than hardcoding `18` inside Circom and forcing a new trusted setup ceremony whenever policy changes, the system decouples attestation from policy threshold:

- *Canonical Issuer Attestation (`ZKACCESS-CRED-V1`):* When the issuer admin validates a synthetic calendar date and generates a fresh random field salt inside the issuer browser, the issuer service verifies calendar correctness, computes `commitment = Poseidon(birthDateInt, salt)`, signs the exact domain-separated big-endian length-prefixed payload `(credentialId, commitment, issuedAt, expiresAt, issuerName)` with Ed25519, and returns the private JSON download without persisting `birthDate`, `salt`, or the request body.
- *UTC Age Cutoff Calculation (`src/age-policy.mjs`):* When an authenticated operator requests a challenge for an active rule (e.g., `minimumAge = 18` or `19`), the verifier reads the server UTC date `(Y, M, D)` at challenge creation time and stores `cutoff = (Y - minimumAge) * 10000 + M * 100 + D` (handling leap-year birthdays on non-leap February 28/March 1 boundaries deterministically). That stored cutoff stays pinned for the challenge’s 5-minute lifetime, even across UTC midnight.
- *Circuit Constraints (`circuits/age18.circom`):* With private witnesses `(birthDate, salt)` and public signals `[requestTag, commitment, cutoff, challengeHash]`, the R1CS constraints prove simultaneously that: (1) `Poseidon(birthDate, salt) == commitment`, (2) `birthDate <= cutoff` via `LessEqThan(32)`, and (3) `requestTag == Poseidon(commitment, challengeHash)`, binding the proof irreversibly to one server-issued challenge.

== Atomic Challenge State Machine & Check Order

@fig-lifecycle illustrates both the SQLite challenge lifecycle and the strict eight-stage verification order enforced on `POST /api/verifications`.

#figure(
  block(
    breakable: false,
    stroke: 0.8pt + border,
    radius: 4pt,
    inset: 6pt,
    fill: white,
    image("assets/verification-lifecycle.svg", width: 100%),
  ),
  caption: text(size: 8.8pt, fill: slate)[Challenge state transitions (top) and ordered verifier check sequence (bottom). Pre-claim validation rejects do not consume the challenge; `503` issuer outages cleanly reset the claim for operator retry until expiry.],
) <fig-lifecycle>

Three concurrency and failure invariants eliminate subtle replay bugs:

1. *Early pre-claim filtering:* Missing authentication (`401`), missing/invalid CSRF (`403`), malformed JSON, schema violations, `birthDate`/`salt` leakage (`PRIVATE_FIELD_SUBMITTED`), or cross-session challenge IDs (`404 CHALLENGE_NOT_FOUND`) fail before claiming the SQLite challenge row.
2. *Single-winner atomic claim (`verifying`):* Once structural validation and `requestTag` recomputation pass, `claimChallengeForVerification` executes a conditional SQLite update (`WHERE challenge_hash = ? AND state = 'issued'`). Under simultaneous duplicate submissions (`REPLAY-05`), exactly one request transitions the row to `verifying` and completes verification; all racing duplicates observe `used` / `verifying` and receive `CHALLENGE_REPLAYED`.
3. *Fail-closed outage recovery & crash safety:* Signature mismatches (`SIGNATURE_INVALID`), signal tampering (`SIGNALS_MISMATCH`), credential expiry (`CREDENTIAL_EXPIRED`), definitive `revoked`/`unknown` issuer statuses, and invalid proofs (`PROOF_INVALID`) settle atomically as `used` inside one SQLite transaction. Conversely, if the loopback issuer status call times out (`>2s`), returns `5xx`, or fails transport (`ISSUER_UNAVAILABLE`, HTTP `503`), the server rolls the challenge back to `issued` so an operator can click *Retry same challenge* once the issuer returns. Any claim stranded in `verifying` during an abrupt Node process crash is automatically reset to `issued` at startup if still unexpired.

// ============================================================================
// SECTION 4: LIVE SYSTEM WALKTHROUGH & ROLE SCREENSHOTS
// ============================================================================
= Live System Walkthrough & Role Evidence

To prove end-to-end usability beyond unit mocks, an isolated dual-service instance (`ZK_ACCESS_ROOT` in `os.tmpdir()`, commit `04d209e`) was driven in real Playwright Chromium (`1280x800` desktop and `375x812` mobile viewports) across all four user roles, achieving a `100 / 100` UI/runtime health score with zero console or uncaught page errors.

== Issuer Admin Workflow (:3001)

After signing into the isolated issuer service (issuing `HttpOnly; SameSite=Strict` cookie `zk_issuer_session`), the issuer admin enters a synthetic birth date (e.g., `2000-01-01`, `2008-11-30`, or underage `2015-01-01`), downloads the nine-field private credential JSON, manages issuer-only users, and can revoke compromised credentials without exposing dates or salts in the issuer metadata ledger.

#framed_shot(
  "assets/01-issuer-desk.png",
  [Issuer Desk (`:3001`) after issuing four synthetic credentials. Stored rows show only opaque ID, timestamps, and active/revoked status—no `birthDate`, `salt`, or commitment.],
  width: 96%,
) <fig-issuer>

== Operator Proving, Outage Recovery & Replay Workflow (:3000)

The operator loads a private credential JSON file into `/operator`, selects *Request challenge and prove*, and generates the Groth16 proof in WebAssembly (~`316–535 ms` observed in live Chromium after warm-up). Network payload inspection (`QA-05`) confirmed `birthDate` and `salt` never leave the browser. Stopping the issuer mid-flow triggers fail-closed `503 ISSUER_UNAVAILABLE` with `#retry-submit` preserved, allowing *Retry same challenge* to succeed immediately after issuer restart (@fig-op-allow, @fig-op-outage).

#grid(
  columns: (1fr, 1fr),
  gutter: 10pt,
  [
    #framed_shot(
      "assets/02-operator-allow.png",
      [Operator view confirming `PROOF_VALID` (`allow`), nonce status `fresh`, proof size, client/server timings, and one-click *Replay last proof* control.],
    ) <fig-op-allow>
  ],
  [
    #framed_shot(
      "assets/03-operator-outage-retry.png",
      [Fail-closed outage handling: issuer stop yields `503 ISSUER_UNAVAILABLE`; after issuer restart, *Retry same challenge* settles `allow` (`PROOF_VALID`).],
    ) <fig-op-outage>
  ],
)

== Mobile Responsiveness, Viewer Isolation & Authorization Enforcement

@fig-mobile confirms responsive layout geometry on `375x812` mobile (`0 px` horizontal overflow). @fig-viewer and @fig-export-denied demonstrate strict role isolation: authenticated viewers see filtered decision outcomes and evidence without timing measurements or export controls; probing `GET /api/reports/export` directly returns `403 {"code":"AUTH_DENIED"}` and writes an `authz.denied` audit record.

#grid(
  columns: (0.62fr, 1.38fr),
  gutter: 10pt,
  align: top,
  [
    #framed_shot(
      "assets/05-operator-mobile.png",
      [Operator dashboard at `375x812` mobile (`0 px` horizontal overflow).],
      width: auto,
      height: 4.95in,
    ) <fig-mobile>
  ],
  stack(
    spacing: 8pt,
    [
      #framed_shot(
        "assets/06-viewer-dashboard.png",
        [Viewer workspace displaying filtered history and evidence without timing metrics or export buttons.],
        width: 96%,
      ) <fig-viewer>
    ],
    [
      #framed_shot(
        "assets/v1-viewer-export-denied.png",
        [Direct browser navigation to `/api/reports/export?format=json` while signed in as `viewer` returns `AUTH_DENIED`.],
        width: 96%,
      ) <fig-export-denied>
    ],
  ),
)

== App Admin Governance & Login Lockout Protection

App administrators configure the active age rule (`13–25`) and challenge TTL, with browser confirmation prompts backed by HTTP `409` confirmation guards whenever lowering the minimum age or extending challenge lifetime. Admin views also inspect paginated, trigger-locked `audit_events` and create/manage app users (@fig-admin). @fig-lockout confirms real-time brute-force lockout feedback: five invalid login attempts trigger `LOGIN_LOCKED` (`429`) rendered safely without enumerating valid accounts.

#grid(
  columns: (1.05fr, 0.95fr),
  gutter: 10pt,
  align: top,
  [
    #framed_shot(
      "assets/04-admin-dashboard.png",
      [Admin workspace (`:3000`) showing `age-at-least-18` restored as rule v3, user creation (`qa-viewer-2`), and paginated audit ledger (`33` events).],
      width: auto,
      height: 5.55in,
    ) <fig-admin>
  ],
  stack(
    spacing: 10pt,
    [
      #framed_shot(
        "assets/07-login-locked-ui.png",
        [Persistent brute-force throttling displaying `"Sign-in temporarily limited. Try again later."` (`HTTP 429` after 5 failed password attempts).],
        width: 100%,
      ) <fig-lockout>
    ],
    callout("Verified Admin & Lockout Controls", bg: ice, accent: teal)[
      - *Rule Hysteresis Protection:* Lowering `minimumAge` (e.g., `19 -> 18`) or increasing challenge TTL triggers HTTP `409 CONFIRMATION_REQUIRED` and a native confirm dialog; dismissing preserves the stricter policy (`QA-10`).
      - *Audit Ledger Immutability:* Direct SQLite `UPDATE` on `audit_events` fails immediately at the database trigger layer (`QA-15`).
      - *Account-Enumeration Safe Throttling:* Unknown usernames execute a constant-work dummy `scrypt` check before persistent per-IP and per-username counters enforce lockout.
    ],
  ),
)

// ============================================================================
// SECTION 5: EVALUATION, TESTS & BENCHMARK RESULTS
// ============================================================================
= Evaluation, Test Suites & Benchmark Results

All automated test gates, Groth16 circuit checks, isolated crash-recovery rehearsals, and latency benchmarks ran against final commit `04d209e` on Node.js `v24.14.1` (`win32/x64`).

== Suite Execution Summary (`T1`–`T4` & `T-final`)

#block(breakable: false)[
#table(
  columns: (1.15fr, 1.35fr, 0.9fr, 2fr),
  table.header([Gate / Suite], [Execution Command], [Outcome], [Verified Coverage Scope]),
  [Full Automated Suite], [`npm test`], [#badge("100 / 100 PASS") (`24.96 s`)], [Age boundary matrix (`AGE-01..07`), Ed25519 vectors, strict JSON/charset/`>64 KB`/`415` audits, status router, RBAC, scrypt lockouts, rule confirm, audit immutability, retention purge, CSV neutralization, browser proving.],
  [Groth16 Sanity Check], [`npm run zk:check`], [#badge("PASS") (`721 B` proof)], [Proves eligible boundary witness against `zk/artifacts/manifest.json` digests and rejects underage witness at circuit line 27 (`LessEqThan`).],
  [Isolated `D4` Rehearsal], [`npm run rehearse:d4`], [#badge("15 / 15 PASS") (`14.30 s`)], [Isolated `ZK_ACCESS_ROOT` in `os.tmpdir()`, relative-path rejection, full `allow`/`replay`/`underage`/`revoke`/viewer `403`/rule `409` & restore (`v3`), CSV export, `app` crash/restart recovery (`'verifying' -> 'issued'`).],
  [Playwright Chromium QA], [`node .../e2e-playwright-qa.mjs`], [#badge("15 / 15 PASS") (Health `100`)], [Real headless Chromium across all 4 roles, live outage `503` recovery, rule dialogs, `0` console errors, `0` page errors, `5` wire `POST /api/verifications` payloads free of `birthDate`/`salt`.],
)
]

== Age Boundary Matrix (`T1` — `AGE-01` to `AGE-07`)

Tests hold the challenge UTC issue date fixed via injectable server clock (`test/age18-truth-table.test.mjs`, `test/age-policy.test.mjs`), confirming exact birthday transitions and February 29 non-leap rollover behavior.

#block(breakable: false)[
#table(
  columns: (0.65fr, 0.95fr, 0.95fr, 0.6fr, 2.05fr, 0.55fr),
  [Case], [Synthetic DOB], [UTC Challenge], [Expect], [Observed Result & Proof Behavior], [Status],
  [`AGE-01`], [`2008-11-09`], [`2026-11-09`], [Allow], [Exact 18th birthday: Groth16 proof generated and verified `true`.], [#badge("PASS")],
  [`AGE-02`], [`2008-11-10`], [`2026-11-09`], [Deny], [Day before 18th: witness rejected at circuit line 27 (`LessEqThan`).], [#badge("PASS")],
  [`AGE-03`], [`2008-11-08`], [`2026-11-09`], [Allow], [Day after 18th: Groth16 proof generated and verified `true`.], [#badge("PASS")],
  [`AGE-04`], [`2008-02-29`], [`2026-02-28`], [Deny], [Leap DOB in non-leap year on Feb 28: witness rejected (`LessEqThan`).], [#badge("PASS")],
  [`AGE-05`], [`2008-02-29`], [`2026-03-01`], [Allow], [Leap DOB reaches eligibility on March 1 in non-leap 2026: verified `true`.], [#badge("PASS")],
  [`AGE-06`], [`2006-02-28`], [`2024-02-29`], [Allow], [Prior non-leap DOB in leap year on Feb 29: proof verified `true`.], [#badge("PASS")],
  [`AGE-07`], [`2006-03-01`], [`2024-02-29`], [Deny], [March 1 DOB checked on Feb 29 2024: witness rejected (`LessEqThan`).], [#badge("PASS")],
)
]

== Credential, Misuse & Replay Matrix Summary (`CRED-01..16` & `REPLAY-01..13`)

Every scenario defined in `docs/test-matrix.md` (`16` credential/input misuse checks and `13` replay/outage/recovery checks) passes automated verification. Representative high-risk paths are summarized below.

#block(breakable: false)[
#table(
  columns: (0.95fr, 1.85fr, 1.5fr, 0.9fr),
  table.header([Case IDs], [Tested Scenario & Adversarial Input], [Observed Server / Circuit Outcome], [Result]),
  [`CRED-01..03`], [Valid attestation vs. altered signed field vs. forged Ed25519 signature], [Valid -> `PROOF_VALID`; altered/forged -> `SIGNATURE_INVALID` (`consumesChallenge: true`); no sig/commitment leaked.], [#badge("PASS")],
  [`CRED-04..06`], [Expired credential (`>90d`), mismatched witness, or revoked credential], [Denied deterministically (`CREDENTIAL_EXPIRED`, witness failure, `CREDENTIAL_REVOKED`).], [#badge("PASS")],
  [`CRED-12..14`], [Duplicate keys, `>4 KB`/`>16 KB`/`>64 KB` bodies, `415` media type, `birthDate`/`salt` in `POST`], [Rejected pre-claim (`MALFORMED_INPUT`, `PAYLOAD_TOO_LARGE`, `UNSUPPORTED_MEDIA_TYPE`, `PRIVATE_FIELD_SUBMITTED`) & audited.], [#badge("PASS")],
  [`CRED-16`], [Authenticated loopback status `POST` (`>1 KB`, `415`, timeout, unknown token)], [Enforces `1 KB` limit, `415` rejection, `active`/`revoked`/`unknown`, fails closed `503` on outage.], [#badge("PASS")],
  [`REPLAY-01..05`], [Single valid use, repeat submission, TTL expiry, wrong session, parallel race], [First wins (`PROOF_VALID`); repeat/race get `CHALLENGE_REPLAYED`; wrong session `404` stays `issued`.], [#badge("PASS")],
  [`REPLAY-06..07`], [Node process crash/restart with both unused and used challenges persisted], [Used challenge stays `CHALLENGE_REPLAYED`; unused & stranded `verifying` recover cleanly.], [#badge("PASS")],
  [`REPLAY-11..13`], [Challenge crossing UTC midnight; `503` issuer outage retry; revocation consume], [Issue-day cutoff held for 5m TTL; `503` leaves challenge `issued` for retry; revocation consumes.], [#badge("PASS")],
)
]

== Performance Benchmark Results (`T3` — Node.js `v24.14.1`)

Repeatable latency and payload measurements (`npm run zk:bench -- --write`) executed on `Intel(R) Core(TM) i7-7820HQ @ 2.90GHz` (8 logical cores, `16,232 MB` RAM, `snarkjs 0.7.6`), using `2` warm-up runs followed by `10` measured runs per suite (`docs/benchmarks/zk-benchmark-results.json`). Notice how pure cryptographic verification (`23.78 ms` median) and end-to-end HTTP verification including SQLite commit (`29.31 ms` median) remain sub-35 ms, whereas one-time client proof generation averages `833.32 ms` (single-threaded Node `fullProve`) and proof serialization stays compact at `724` bytes.

#figure(
  block(
    breakable: false,
    stroke: 0.8pt + border,
    radius: 4pt,
    inset: 6pt,
    fill: white,
    image("assets/t3-latency-chart.svg", width: 100%),
  ),
  caption: text(size: 8.8pt, fill: slate)[Dual-scale `T3` benchmark distribution across 10 measured runs (`2` warmups). Top panel (`0–45 ms`) resolves server decision and HTTP round-trip medians cleanly without visual compression from the `~800 ms` prover.],
) <fig-bench>

#block(breakable: false)[
#table(
  columns: (1.5fr, 1.55fr, 0.55fr, 0.6fr, 0.6fr, 0.6fr),
  inset: (x: 5pt, y: 3.4pt),
  table.header([Benchmark Suite], [Measured Metric], [Min], [Median], [Mean], [Max]),
  [Pure Crypto (`groth16`)], [Proof generation (`singleThread: true`, ms)], [727.75], [*799.66*], [833.32], [1023.00],
  [Pure Crypto (`groth16`)], [Verifier `verifyAgeProof()` (ms)], [17.54], [*23.78*], [23.29], [30.39],
  [Pure Crypto (`groth16`)], [Proof JSON size (bytes)], [721], [*724*], [723.80], [726],
  [Pure Crypto (`groth16`)], [Public signals JSON size (bytes)], [247], [*249*], [248.90], [250],
  [HTTP `POST /api/verifications`], [Server `decisionLatencyMs` (ms)], [21], [*24.50*], [24.90], [30],
  [HTTP `POST /api/verifications`], [Client round-trip `endToEndHttpMs` (ms)], [23.64], [*29.31*], [29.18], [34.78],
)
]

*Historical Classroom Demo CSV Contrast (November 28 run):* During the earlier live classroom browser demonstration (`zk-access-report.csv`, `8` recorded UI decisions exported before `04d209e` hardening), `PROOF_VALID` (`4` rows) had a server median of `66 ms` (range `56–856 ms`, dominated by cold WASM/zkey loading or status round-trip), `CHALLENGE_REPLAYED` (`3` rows) short-circuited in `1–2 ms` (median `2 ms`), and `CREDENTIAL_REVOKED` (`1` row) returned in `15 ms`. Earlier Node `v24.18.0` crypto-only baselines measured `623.10 ms` prove / `21.10 ms` verify / `723 B` proof without HTTP endpoint coverage, motivating the new `httpEndToEnd` benchmark added in the final build.

#pagebreak(weak: true)
// ============================================================================
// SECTION 6: THREAT MODEL & SECURITY CONTROLS
// ============================================================================
= Threat Model, Security Controls & Hardening (`T01`–`T11`)

Every threat identified across the browser, service, and storage trust boundaries maps directly to an implemented preventive or detective control verified at `04d209e`.

#block(breakable: false)[
#table(
  columns: (0.45fr, 1.2fr, 1.85fr, 1.3fr, 0.55fr),
  inset: (x: 5pt, y: 3.4pt),
  [ID], [Threat & Attack Vector], [Implemented Mitigation], [Verification Evidence], [State],
  [`T01`], [Forged credential metadata], [Canonical `ZKACCESS-CRED-V1` Ed25519 signature verified with configured issuer public key prior to proof evaluation.], [`credential-signing.test.mjs`, `issuance-verification.test.mjs`], [#badge("PASS")],
  [`T02`], [Chosen or invalid birth date], [Server calendar check + Poseidon commitment bound by circuit opening (`LessEqThan(32)`).], [`issuer-date.test.mjs`, `age18-truth-table.test.mjs`, `zk-check`], [#badge("PASS")],
  [`T03`], [Proof or challenge substitution], [Verify `[requestTag, commitment, cutoff, challengeHash]`; recompute `requestTag` and match session.], [`verification-request.test.mjs`, `zk-contract.test.mjs`], [#badge("PASS")],
  [`T04`], [Replay & parallel race submission], [248-bit SHA-256 nonce hash, atomic SQLite claim (`issued -> verifying -> used`), single-TX audit + decision.], [`issuance-verification.test.mjs`, `d4-rehearsal.mjs`], [#badge("PASS")],
  [`T05`], [Unauthorized role invocation], [Server session RBAC (`AUTH_DENIED`) + redacted `authz.denied` audit entry; viewer timing/export strip.], [`endpoint-authorization.test.mjs`, `QA-12` (`AUTH_DENIED`)], [#badge("PASS")],
  [`T06`], [CSRF & stale session reuse], [`HttpOnly; SameSite=Strict`, CSRF header on all writes, login ID rotation, `30m`/`8h` expiry, logout purge.], [`sessions-login.test.mjs`, `app-policy.test.mjs`], [#badge("PASS")],
  [`T07`], [Duplicate keys / oversized / `415` DoS], [Uniform `rawJsonBody`/`strictJsonBody`, duplicate-key rejection, `4 KB`/`16 KB`/`1 KB` caps, audited `>64 KB`/`415`/`400`.], [`credential-json.test.mjs`, `issuer-status.test.mjs`], [#badge("PASS")],
  [`T08`], [Private witness or secret leakage], [Proving local to browser; private keys in ignored `.local/`; allowlisted exports + CSV formula neutralization.], [`browser-proving.test.mjs`, `report-export.test.mjs`], [#badge("PASS")],
  [`T09`], [Revoked credential or issuer outage], [Authenticated `2s`-timeout loopback status check; revoked consumes (`CREDENTIAL_REVOKED`), `503` leaves retryable.], [`issuer-status.test.mjs`, `QA-08` outage recovery], [#badge("PASS")],
  [`T10`], [Audit tampering or silent purge], [SQLite `BEFORE UPDATE`/`DELETE` triggers block edits; purges run only via `retention_guard` (`90d`/`7d`) & log `retention.purged`.], [`retention.test.mjs`, `QA-15` trigger check], [#badge("PASS")],
  [`T11`], [Local issuer signing-key exposure], [Kept in git-ignored `.local/issuer/` (`ZK_ACCESS_ROOT`); never returned on HTTP; split OS UIDs required in prod.], [`local-setup.mjs`, `limitations.md` boundary], [#badge("DEMO", fg: warn_fg, bg: warn_bg)],
)
]

== Post-Draft Hardening Resolved Before Submission (`04d209e`)

An independent review and real-browser audit resolved every gap flagged in the preliminary V1 draft:
- *Uniform audited HTTP body rejection:* Refactored `src/http/json-body.mjs` (`rawJsonBody` / `strictJsonBody`) so non-JSON `415`, oversized `>64 KB` / `>1 KB` `413`, bad UTF-8 charset, and malformed JSON `400` rejections all pass through handlers that persist security audit rows before replying.
- *Env validation & lockout UX fixes:* Added strict integer port validation for `ISSUER_PORT`, updated `LOGIN_LOCKED` UI handling in `app.js` and `issuer.js` to display clean retry guidance without leaking account existence, and added `<link rel="icon" href="data:,">` across all five HTML pages after Chromium Playwright caught `/favicon.ico` `404` console noise.

// ============================================================================
// SECTION 7: LIMITATIONS & ETHICAL CONSIDERATIONS
// ============================================================================
= Limitations & Ethical Considerations

1. *Single-party trusted setup boundary:* `npm run zk:setup` runs a deterministic local Powers of Tau plus one circuit contribution for reproducibility. Production deployments require a multi-party trusted setup ceremony so no single participant can retain toxic waste.
2. *Same-OS-account key isolation:* Under local laptop demonstration mode, both `app` and `issuer` read ignored `.local/` subdirectories under the same OS user account (`T11`). Production hosting requires dedicated OS service identities, filesystem ACLs, and hardware/KMS-backed Ed25519 keys.
3. *Persistent credential linkability disclosure:* Reusing one opaque `credentialId` and signed `commitment` permits correlation across verification attempts by the verifier (necessary here to support simple issuer-side revocation lookup). Full cross-session unlinkability would require anonymous credentials or cryptographic accumulator revocation.
4. *Synthetic-only data & minimization ethics:* All tests, setup helpers, and browser demos mandate synthetic birth dates (`2000-01-01`, `2008-11-09`, `2015-01-01`). Submitting real personal IDs is disallowed operationally; technically, `POST /api/verifications` refuses `birthDate`/`salt` (`PRIVATE_FIELD_SUBMITTED`), audit context fields use HMAC-redacted `usernameHash` / `ipHash`, and automated jobs enforce `90`-day retention for results/audits/issuer records and `7`-day post-expiry cleanup for hashed challenges.
5. *Benchmark boundary:* `npm run zk:bench` measures single-laptop Node `groth16.fullProve` (`singleThread: true`) and `:memory:` loopback SQLite; real multi-user concurrent throughput and browser cold WASM cache download vary by hardware.

// ============================================================================
// SECTION 8: RUNBOOK & FINAL SIGN-OFF
// ============================================================================
= Setup, User & Administrator Runbook

== Clean Installation & Verification

Require Node.js `v24+` and `npm`. Run from repository root (`npm run local:accounts` interactively prompts for >= 12-character passwords for initial `app` and `issuer` admin accounts):

```powershell
npm ci
npm run local:setup
npm run local:accounts
npm test
npm run zk:check
npm run rehearse:d4
```

Start both loopback services in separate terminals and verify `/health`:
- Terminal 1 (`app` on `:3000`): `npm run start:app` -> `GET http://127.0.0.1:3000/health` (`200 OK`)
- Terminal 2 (`issuer` on `:3001`): `npm run start:issuer` -> `GET http://127.0.0.1:3001/health` (`200 OK`)

== Classroom Walkthrough & Recovery Operations

- *Issuer Admin (`:3001`):* Sign in, enter synthetic DOB (e.g., `2000-01-01` and `2015-01-01`), click *Issue credential*, download private JSON, and pass cleanly to Operator. Revoke an issued ID on `:3001` when demonstrating `CREDENTIAL_REVOKED`.
- *App Admin (`:3000`):* Create `operator` and `viewer` accounts, inspect *Recent audit events*, test raising `minimumAge` (`18 -> 19` -> confirms block on 18-year-old credential), and restore `18` (`409` confirmation prompt -> `Accept`).
- *Operator (`:3000`):* Import credential JSON, click *Request challenge and prove*, inspect timing/evidence details, click *Replay last proof* (`CHALLENGE_REPLAYED`), temporarily stop Issuer (`503 ISSUER_UNAVAILABLE`) -> restart Issuer -> click *Retry same challenge* (`PROOF_VALID`), filter history, and export sanitized CSV/JSON.
- *Viewer (`:3000`):* Verify sanitized decision list hides timing metrics and export buttons; navigate to `/api/reports/export?format=json` to confirm live `403 AUTH_DENIED`.
- *Clean Service Restart Recovery:* Kill (`SIGTERM`) and restart `app` with existing `.local/` or `ZK_ACCESS_ROOT` SQLite files. Confirm active cookie sessions, historical decisions, append-only audit logs, and replay protection persist across restart, and any interrupted `'verifying'` challenge claim recovers to `'issued'`.

#v(8pt)
#callout("Final Engineering Acceptance Sign-Off (Commit 04d209e)", bg: allow_bg, accent: allow_fg, title_color: allow_fg)[
  #table(
    columns: (1.2fr, 2.3fr),
    stroke: 0.45pt + border,
    fill: (x, y) => if y == 0 { allow_fg } else { white },
    [Acceptance Criterion], [Final Verified Status (November 30, 2026)],
    [Submission Commit & Tree], [`04d209e369d9af36ce6cf72a4707a842d384a051` · clean working tree (`Node v24.14.1`)],
    [Automated Suite (`>= 80%` Gate)], [`100 / 100` passed (`100%`, `0` failed, `0` skipped) · `npm run zk:check` passed (`721 B`)],
    [Isolated Rehearsal & Crash Recovery], [`npm run rehearse:d4`: `15 / 15` passed in `14,301 ms` (`ZK_ACCESS_ROOT` in `os.tmpdir()`)],
    [Real-Browser E2E & Threat Review], [Playwright Chromium `15 / 15` passed · Health Score `100 / 100` · Threats `T01–T11` verified],
    [Critical Defects Outstanding], [`0` unresolved critical authorization, injection, secret-exposure, or unsafe-file defects],
    [Engineering Sign-Off], [*Approved for submission* (Team 4 · Class 2; external rubric grading by instructor/TA)],
  )
]
