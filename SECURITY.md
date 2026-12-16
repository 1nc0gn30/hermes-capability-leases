# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.1.1` (`1.1.x`) | Yes |
| `1.0.x` | Upgrade to `1.1.1` |

---

## Cryptographic Integrity & Key Management

- **HMAC-SHA256 Lease Signing**: Every lease record is signed with a local 256-bit key (`secrets.token_hex(32)`) over an unambiguous canonical JSON payload:
  `[lease_id, capability, scope, issued_at, expires_at, issued_by]`.
- **Constant-Time Verification**: Lease signatures are verified using `hmac.compare_digest` on every `lease_verify`, `lease_list`, `/leases renew`, and `pre_tool_call` evaluation. Tampering with any signed field invalidates the lease immediately (`status: "tampered"`), and tampered leases are never re-signed by `/leases renew`.
- **Atomic `0600` Key & Database Creation**:
  - `<HERMES_HOME>/plugin-data/capability-leases/signing.key` is created lazily on first lease issuance via `os.open(..., O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)` plus `os.fchmod(fd, 0o600)` and `os.fsync(fd)`.
  - `<HERMES_HOME>/plugin-data/capability-leases/leases.db` is created atomically with `0o600` permissions, and loosely permitted existing `signing.key` / `leases.db` files are tightened back to `0o600` on open.
- **Symlink Refusal**: Before any read, write, or quarantine operation, symlink checks reject symlinks on `plugin-data`, `plugin-data/capability-leases`, `signing.key`, `leases.db`, `leases.db-wal`, and `leases.db-shm`.
- **Store Self-Protection**: In `approve` and `enforce` modes, `pre_tool_call` blocks direct filesystem tool reads or writes targeting `<HERMES_HOME>/plugin-data/capability-leases/`.

---

## Fail-Closed Corrupt-DB Auto-Quarantine

- On every SQLite ledger open, `broker._connect` executes `PRAGMA integrity_check(1)`, and `_run_db_op` intercepts corruption `sqlite3.DatabaseError` exceptions during queries or writes.
- When corruption is detected (for example, truncated files or damaged B-tree pages after power loss):
  1. The SQLite connection is closed immediately.
  2. Symlink and regular-file checks run on `leases.db`, `leases.db-wal`, and `leases.db-shm`.
  3. Affected files are renamed to `<name>.corrupt.<utc_timestamp>` and kept at `0o600` for offline forensic inspection.
  4. A clean empty SQLite WAL ledger is initialized and records a `db_quarantined` audit entry.
- **Fail-Closed Guarantee**: Because the recovered ledger contains zero active leases, all gated sensitive capabilities (`FS_WRITE`, `NET_EGRESS`, `SHELL_EXEC`, `DELEGATION`) are denied in `enforce` mode (`{"action": "block", ...}`) and escalated to human approval in `approve` mode (`{"action": "approve", ...}`) until a human operator explicitly issues a fresh lease via `/leases grant`. This plugin never fails open and never auto-approves.

---

## NousResearch Catalog Rules 11, 12 & 13 Compliance

### Rule 11 — Secret Redaction & Credential Hygiene
- This plugin performs zero outbound network requests and never reads `.env` files, `auth.json`, OS keyrings, or unrelated credential stores.
- All persisted audit target previews, lease notes, OWASP audit evidence snippets, and tool error messages pass through `ctx.redact_text(..., force=True)` (when bound), built-in token/JWT/query-secret redaction patterns, and POSIX/macOS/Windows home-directory scrubbing.
- `post_tool_call` stores only bounded telemetry (`duration_ms`, compact status, redacted target preview, `lease_id`) and never persists raw tool outputs or file contents.

### Rule 12 — Human-in-the-Loop Governance
- Default settings are `enforcement_mode: "audit"` and `allow_agent_issue: false`, so unattended runs are never unexpectedly broken and agents cannot self-grant capabilities.
- In `approve` mode, unleased sensitive tool calls strictly escalate via `{"action": "approve", "rule_key": "capability-leases:<CAP>:<tool>", ...}`. The plugin never returns an auto-approve override and never bypasses Hermes approval prompts.
- Lease renewal (`/leases renew`) is exposed strictly as an operator slash subcommand and enforces positive bounded durations capped at `86400` seconds remaining TTL.

### Rule 13 — Operational & Storage Disclosures
- Durable state is stored strictly under `<HERMES_HOME>/plugin-data/capability-leases/` (resolved dynamically per profile via `get_hermes_home()` / `mkdir_under_hermes_home()` with `ImportError` fallback). Zero writes target the plugin install directory.
- Read-only queries (`/leases audit`, `lease_list`, `lease_verify`) create zero directories or database files when run against a fresh `HERMES_HOME`.
- SQLite tables are bounded: `audit_log` is pruned to at most 5,000 rows, and expired/revoked `leases` history is pruned beyond 2,000 rows without evicting active leases.
- **Scope Matching & ReDoS Protection**: Scope matching enforces lexical path normalization (blocking `..` traversal), strict URL hostname/port parsing with percent-decoded path normalization (blocking `%2e%2e`, query, path, and userinfo spoofing), shell chaining and process-substitution (`<(` / `>(`) defense on narrow `SHELL_EXEC` scopes, decoy-resistant multi-target batch verification, and a 100% pure-Python `O(N * M)` tokenized two-pointer glob matcher supporting `*`, `?`, and POSIX `[...]` character classes with zero `fnmatch` or user-supplied regex execution. All constant regexes use strictly bounded quantifiers and capped input sizes.

---

## Responsible Disclosure

If you discover a security vulnerability in `hermes-capability-leases`:

1. **Do not** open a public issue with exploit details before a fix is available.
2. Report privately via GitHub Security Advisories at:
   `https://github.com/1nc0gn30/hermes-capability-leases/security/advisories/new`
3. Include affected version, reproduction steps, and impact assessment.
4. Maintainer (`@1nc0gn30`, Neal Frazier Tech) aims to acknowledge reports within 48 hours and release a patched version promptly.

---

Engineered by Neal Frazier Tech (@1nc0gn30) • NullAI Platform
