# Operational Runbook — Sextant (`sextant`)

**Repository:** `https://github.com/tsiscoe/Sextant`  
**Stack:** Pure Rust 2024 (`sextant` / `sextant_core` v0.1.2, `#![forbid(unsafe_code)]`) + SQLite WAL (`rusqlite` bundled) + BLAKE3 / Ed25519 + Ratatui v0.30 + Windows-latest CI  
**Last Verified:** 2026-12-16  
**Owner:** tsiscoe / Security Fleet Operations  
**Estimated Total Time:** 10–15 minutes (build, wrap/record session, verify-path, export-graph)

---

## 1. Operational Mental Model

Sextant is a cryptographic flight recorder for autonomous agent execution. It binds a session's policy, tool calls, and sub-agent forks into an Ed25519-signed, BLAKE3-chained binary ledger with an optional SQLite WAL index, and extracts compact logarithmic Merkle witnesses so any third party can verify what an agent ran offline.

### Core Technical Components

| Component | Mechanism | Threat Closed |
| :--- | :--- | :--- |
| **Ephemeral Session Signer (`init` / `wrap`)** | Generates a fresh OS-entropy `Ed25519` session keypair (`ZeroizeOnDrop`) and binds `session_id`, verifying key, and `policy_file` digest into the session root `H_0` (`BLAKE3_DERIVE("SEXTANT_SESSION_V1", ...)`). | Unattributed tool execution, post-hoc policy substitution |
| **BLAKE3 Hash-Chain & Binary Ledger (`.sext` + SQLite WAL)** | Records every `invoke`, fork, and `SessionFinalize` event as a signed `LedgerEntry` chained into an `AccumulatorState`, optionally indexed in SQLite WAL (`rusqlite` bundled) with bounded 16 MiB stdout/stderr capture. | Missing or reordered execution steps, unclosed sub-agent forks |
| **O(log k) Merkle Witness & Notary Verification (`verify-path` / `export-graph`)** | Extracts compact `ProvenanceWitness` proofs for any sequence index and verifies finalized ledgers or `ExternalNotary` witnesses against an explicit `--notary-verifying-key`. | Tampered execution logs, untrusted external notary claims (`NEW-01`) |

---

## 2. Staleness Tracking

| Watched File | Check Command | Affects |
| :--- | :--- | :--- |
| `Cargo.toml` | `git log -1 --format="%h %ci" -- Cargo.toml` | Binary (`sextant`), dependencies, edition |
| `Cargo.lock` | `git log -1 --format="%h %ci" -- Cargo.lock` | Locked crate versions, `cargo audit` |
| `src/cli.rs` | `git log -1 --format="%h %ci" -- src/cli.rs` | CLI subcommands, flags, limits |
| `.github/workflows/ci.yml` | `git log -1 --format="%h %ci" -- .github/workflows/ci.yml` | CI runner, lint, test, RustSec gate |

If any watched file was modified after the **Last Verified** date, re-verify the corresponding steps below.

---

## 3. Pre-Flight Checklist

- [ ] Windows host with Rust toolchain (`rustfmt`, `clippy`, `cargo`) installed
- [ ] Policy JSON file prepared for the session (`--policy-file`)
- [ ] Output paths chosen for the binary ledger (`--ledger-out`) and optional SQLite index (`--db-out`)
- [ ] If verifying an `ExternalNotary` witness, trusted 64-char hex Ed25519 notary verifying key on hand (`--notary-verifying-key`)

### How `SEXTANT_SIGNING_KEY` & Session Keys Are Secured (Disk, Memory & Telemetry)

| Surface | Protection Mechanism |
| :--- | :--- |
| **On Disk (`--key-out`)** | `wrap` keeps the ephemeral `Ed25519` signing key strictly in memory and never writes it to disk. When `init --key-out` is used for multi-step `record` calls, the key file is locked with owner-only filesystem ACLs (`enforce_owner_only_acl`). |
| **In Process Memory** | `SessionSigner` and raw 32-byte `Ed25519` seeds are wrapped in `Zeroize` / `ZeroizeOnDrop` (`Zeroizing`) so secret key bytes are wiped immediately when the session or command exits. |
| **CLI & Telemetry** | Raw signing keys are never accepted as CLI flags (avoiding process-argv exposure); `record` reads strictly from `--signing-key-file` or `SEXTANT_SIGNING_KEY`, terminal output is sanitized (`sanitize_terminal_text`), and `wrap` caps child stdout/stderr capture at 16 MiB and 4,096 JSON-RPC lines. |

---

## 4. Build, Lint & Test Verification (ETA: 3–5 min)

### Step 1: Run formatting, Clippy, and test suite (ETA: 3–4 min)

```powershell
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

`VERIFY:` All three commands exit `0` with zero Clippy warnings and all unit and property-based provenance tests passing.

### Step 2: Build the release binary (ETA: 1–2 min)

```powershell
cargo build --locked --release
.\target\release\sextant.exe --help
```

`VERIFY:` `sextant.exe --help` exits `0` and lists `init`, `wrap`, `record`, `verify-path`, `export-graph`, `tui`.

---

## 5. Recording & Wrapping Execution (ETA: 3–5 min)

### Step 3: Wrap a command inside an ephemeral verified provenance envelope (ETA: 1–2 min)

```powershell
.\target\release\sextant.exe wrap `
  --session-id "sess-001" `
  --policy-file .\policy.json `
  --ledger-out .\sess-001.sext `
  --db-out .\sess-001.db `
  --timeout-secs 120 `
  -- cmd /c echo "agent-step-ok"
```

`VERIFY:` Command exits `0`, writes `sess-001.sext` and `sess-001.db`, and enforces the wall-clock `--timeout-secs` bound.

### Step 4: Initialize a persistent session and append explicit tool records (ETA: 1–2 min)

```powershell
.\target\release\sextant.exe init `
  --session-id "sess-002" `
  --policy-file .\policy.json `
  --ledger-out .\sess-002.sext `
  --key-out .\sess-002.key `
  --db-out .\sess-002.db
```

`VERIFY:` `sess-002.sext` and `sess-002.key` (owner-only ACLs) are created. Append a tool invocation:

```powershell
.\target\release\sextant.exe record `
  --ledger .\sess-002.sext `
  --signing-key-file .\sess-002.key `
  --tool-id "read_file" `
  --args '{"path":"README.md"}' `
  --ret '{"bytes":1024}' `
  --record-type invoke `
  --db-out .\sess-002.db
```

`VERIFY:` Exits `0` and appends the signed node to `sess-002.sext`.

---

## 6. Verification, Graph Export & TUI (ETA: 2–3 min)

### Step 5: Verify a finalized ledger or standalone witness (ETA: 30 sec)

```powershell
.\target\release\sextant.exe verify-path --ledger .\sess-001.sext --policy-file .\policy.json --verbose
```

For an in-progress session without `SessionFinalize`, pass `--allow-in-progress`. For an `ExternalNotary` witness:

```powershell
.\target\release\sextant.exe verify-path --witness .\witness.json --notary-verifying-key <64_HEX_PUBKEY> --verbose
```

`VERIFY:` Exits `0` and confirms intact BLAKE3 Merkle linkage and valid Ed25519 signatures.

### Step 6: Export call-graph or extract an O(log k) witness, or open TUI (ETA: 1 min)

```powershell
.\target\release\sextant.exe export-graph --ledger .\sess-001.sext --format json --out .\graph.json
.\target\release\sextant.exe export-graph --ledger .\sess-001.sext --witness-seq 1 --out .\witness.json
```

`VERIFY:` `graph.json` and `witness.json` are valid JSON. To inspect interactively:

```powershell
.\target\release\sextant.exe tui --ledger .\sess-001.sext
```

`VERIFY:` Ratatui 3-pane provenance inspector opens and displays session nodes.

---

## 7. Incident Response & Rollback

### Ephemeral Signing Key Exposure (`--key-out` or `SEXTANT_SIGNING_KEY`)
1. Immediately delete the exposed key file (`Remove-Item -Force .\sess-002.key`) and clear `$env:SEXTANT_SIGNING_KEY` from the environment.
2. Start a fresh session with `sextant.exe init` so a new ephemeral Ed25519 keypair is generated. Because a holder of the exposed signing seed can rewrite backdated entries and sign a fresh `SessionFinalize`, treat the affected session's entire history as untrusted regardless of timestamps or finalization unless anchored to an independently retained pre-exposure witness or checkpoint.

### Ledger Tamper or Unclosed Fork Detected by `verify-path`
1. Do **not** pass `--allow-in-progress` to mask an unfinalized or forked ledger in production audits.
2. Preserve the `.sext` binary ledger and `.db` SQLite index read-only for forensic comparison against the last verified `ProvenanceWitness`.

---

## 8. Escalation Matrix

| Level | Condition | Action |
| :--- | :--- | :--- |
| L1 | `wrap` hits `--timeout-secs` or hits 16 MiB stdout capture cap | Inspect child command hang/verbosity; adjust `--timeout-secs` |
| L2 | `verify-path` fails on unclosed forks without `--allow-in-progress` | Verify whether agent crashed mid-fork or failed to emit `SessionFinalize` |
| L3 | `verify-path` reports signature, policy-hash, or notary-key mismatch | Quarantine `.sext` ledger as tampered; halt downstream trust decisions |
