# Hermes Capability Leases

![Capability Leases Hermes Plugin Banner](docs/banner.png)

Time-bounded HMAC-SHA256 capability leases, `pre_tool_call` / `post_tool_call` governance hooks, operator `/leases` slash controls, fail-closed SQLite corrupt-DB auto-quarantine, and an offline 8-check OWASP LLM & Agentic manifest auditor (JSON + Hermes `plugin.yaml`) for [Hermes Agent](https://github.com/NousResearch/hermes-agent).

- **Catalog name:** `capability-leases`
- **Version:** `1.1.1`
- **Toolset:** `capability_leases`
- **Runtime dependencies:** None (Python 3.10+ standard library only)
- **Plugin host isolation:** `host` (`host_ready: true`)
- **Security policy:** [SECURITY.md](SECURITY.md) • **Release history:** [CHANGELOG.md](CHANGELOG.md)

---

## Install

Install from GitHub using Hermes Agent's plugin manager:

```bash
hermes plugins install https://github.com/1nc0gn30/hermes-capability-leases
```

Verify installation and manifest health:

```bash
hermes plugins doctor capability-leases
```

---

## Capabilities Governed

| Capability | Example Tools | Gated in `approve` / `enforce` |
|---|---|---|
| `FS_READ` | `read_file`, `search_files`, `list_dir`, `glob`, `grep`, `skill_view`, `skills_list` | Audit-logged only (internal lease store access blocked in `approve`/`enforce`) |
| `FS_WRITE` | `write_file`, `patch` (including V4A multi-file patches), `edit_file`, `delete_file`, `skill_manage` | Yes |
| `NET_EGRESS` | `web_search`, `web_extract` (every URL in `urls`), `browser_exec`, `browser_cdp`, `browser_vault`, `browser_*`, `x_search`, `http_request` | Yes |
| `SHELL_EXEC` | `terminal`, `process_manage`, `execute_code`, `computer_use`, `shell_exec`, `run_command` | Yes |
| `DELEGATION` | `delegate_task` (every entry in `tasks`), `cronjob_manage`, `spawn_subagent`, `fork_agent` | Yes |

Read-only lease inspection tools (`lease_verify`, `lease_list`, `lease_audit_owasp`) are always exempt from capability gating so neither the operator nor the agent can be locked out of inspecting lease state.

### Scope Anti-Bypass Protections

- **Filesystem path normalization (`FS_READ` / `FS_WRITE`)**: Targets and scopes are lexically normalized before matching so traversal sequences such as `/workspace/foo/../../outside/secret.txt` cannot match `/workspace/*`, and `..` segments are refused in granted scopes.
- **Strict URL/host matching (`NET_EGRESS`)**: Host scopes (`*.github.com`) match only the parsed URL hostname/port (never path, query, or `@` userinfo), and full URL scopes percent-decode and normalize URL paths (blocking `%2e%2e` traversal) before matching.
- **Shell chaining defense (`SHELL_EXEC`)**: Narrow command scopes (such as `pytest *`) reject unpermitted shell chaining and subshell tokens (`&&`, `||`, `;`, `|`, `$(`, `<(`, `>(`, backticks, newlines) unless explicitly present in the granted scope.
- **Multi-target batch verification**: Every URL in `web_extract.urls` / `browser_exec.code`, every source/destination path in `move_file`/`rename_file`, every file path in V4A `patch`, every operation in `skill_manage.operations`, and every task in `delegate_task.tasks` must be covered by an active, HMAC-valid lease (including when decoy single-target keys are passed alongside batch arguments).
- **ReDoS-free linear-time glob matching**: Scope matching uses a 100% pure-Python `O(N * M)` tokenized two-pointer glob matcher supporting `*`, `?`, and POSIX `[...]` / `[!...]` / `[^...]` character classes with zero `fnmatch`/regex execution and bounded target and pattern lengths.

---

## Tools (`capability_leases`)

| Tool | Purpose |
|---|---|
| `lease_issue` | Issue a signed, time-bounded capability lease (TTL `60`-`86400` s). Blocked with `operator_required` unless `allow_agent_issue: true` is configured. |
| `lease_verify` | Constant-time HMAC-SHA256 verification of a `lease_id`, checking signature integrity, revocation, expiration, capability, and linear-time scope glob match (`*`, `?`, `[...]`). |
| `lease_revoke` | Immediately revoke a capability lease by `lease_id`. |
| `lease_list` | List leases with live cryptographic integrity/TTL status plus a compact, redacted audit log summary. |
| `lease_audit_owasp` | Run 8 deterministic offline OWASP LLM & Agentic checks on a JSON spec (`spec` / `spec_json`) or Hermes `plugin.yaml` text (`spec_yaml`), returning a `0`-`100` score, `A`-`F` grade, extracted manifest inventory, findings, and concrete fixes. |

## Hooks

- **`pre_tool_call`**: Classifies `(tool_name, args)` into `(capability, targets)` and checks active HMAC-verified leases for every target:
  - `audit` (default): Logs `leased` or `unleased` to `audit_log` (with redacted target preview) and returns `None`.
  - `approve`: For unleased sensitive capabilities (`FS_WRITE`, `SHELL_EXEC`, `NET_EGRESS`, `DELEGATION`), returns `{"action": "approve", "rule_key": "capability-leases:<CAP>:<tool>", "message": "..."}` to escalate to Hermes's human approval gate. Never auto-approves. Direct filesystem tool reads/writes targeting `plugin-data/capability-leases/` are blocked to protect `signing.key` and `leases.db`; lease-store verification errors fail closed by escalating to human approval.
  - `enforce`: Blocks unleased sensitive capabilities with `{"action": "block", "message": "..."}`. Direct filesystem tool reads/writes targeting `plugin-data/capability-leases/` and lease-store verification errors also fail closed (`{"action": "block", ...}`).
- **`post_tool_call`**: Records compact completion telemetry (`duration_ms` from Hermes or monotonic fallback, `status` (`ok`/`error`/`blocked`), `lease_id`, redacted target preview) without storing raw file contents, command outputs, or secrets.

## Operator Slash Command (`/leases`)

Human operators manage leases directly inside any Hermes session:

```text
/leases                                     # List active leases and audit summary
/leases list all                            # List active, expired, revoked, and tampered leases
/leases grant FS_WRITE 900 src/*            # Grant a 15-minute FS_WRITE lease scoped to src/*
/leases grant NET_EGRESS 600 *.github.com
/leases renew lease_a1b2c3d4e5f60708 300    # Extend an active lease by 300s (re-signs HMAC, capped at 86400s)
/leases revoke lease_a1b2c3d4e5f60708       # Revoke immediately
/leases audit                               # Read-only display of recent audit entries (default 10, max 50)
/leases audit 25                            # Show the 25 most recent audit entries (zero files created if DB absent)
/leases mode                                # Display current enforcement_mode and settings
/leases help                                # Command reference
```

- **`/leases renew <lease_id> <extra_seconds>`**: Extends an active, non-revoked, non-expired, HMAC-valid lease by a positive `extra_seconds` bounded by `max_ttl_seconds` (`86400` s remaining TTL cap), recomputes and persists the HMAC-SHA256 signature, and records a `renewed` audit event. Rejects expired, revoked, tampered, unknown, non-positive, or over-cap renewals.
- **`/leases audit [limit]`**: Read-only display of recent redacted ledger audit entries (`1`-`50`, default `10`). Does not create directories or SQLite files when run against a fresh `HERMES_HOME` where `leases.db` does not yet exist.

---

## Configuration

Configure under `plugins.entries.capability-leases.settings` in Hermes plugin settings:

| Setting | Type | Default | Allowed Values | Description |
|---|---|---|---|---|
| `enforcement_mode` | `str` | `"audit"` | `"audit"`, `"approve"`, `"enforce"` | Controls `pre_tool_call` behavior for unleased sensitive capabilities. |
| `default_ttl_s` | `int` | `900` | `60` - `86400` | Default lease lifetime in seconds when `ttl_s` is omitted. |
| `allow_agent_issue` | `bool` | `false` | `true`, `false` | Permits the agent to call `lease_issue`. Keep `false` so only the human operator can grant leases via `/leases grant`. |

Example settings snippet:

```yaml
plugins:
  entries:
    capability-leases:
      settings:
        enforcement_mode: approve
        default_ttl_s: 900
        allow_agent_issue: false
```

---

## Examples

### 1. Operator Grant & Verification

```text
/leases grant FS_WRITE 600 src/*
```

Agent tool verification call:

```json
{
  "lease_id": "lease_a1b2c3d4e5f60708",
  "capability": "FS_WRITE",
  "target": "src/app.py"
}
```

Response:

```json
{
  "ok": true,
  "verification": {
    "lease_id": "lease_a1b2c3d4e5f60708",
    "capability": "FS_WRITE",
    "scope": "src/*",
    "valid": true,
    "signature_valid": true,
    "status": "active",
    "reason": "ok"
  }
}
```

### 2. Offline OWASP LLM & Agentic Manifest Audit (JSON & `plugin.yaml`)

`lease_audit_owasp` accepts either a JSON object/string (`spec` / `spec_json`) or raw Hermes `plugin.yaml` text (`spec_yaml`) parsed with a built-in stdlib YAML-subset parser (zero PyYAML dependency). For `plugin.yaml` inputs, it extracts plugin name, declared tools (`provides_tools` / `tools`), hooks (`provides_hooks` / `hooks`), commands (`provides_commands` / `commands`), network/filesystem/shell/delegation capabilities, `requires_env`, `pip_dependencies`, and `config_schema` keys & defaults before scoring.

```json
{
  "name": "example-mcp",
  "spec": {
    "tools": [
      {"name": "read_docs", "description": "Read-only documentation lookup"}
    ],
    "permissions": ["FS_READ"],
    "endpoints": ["https://docs.example.com"],
    "hooks": ["pre_tool_call"],
    "dependencies": ["pydantic==2.9.2"],
    "scopes": ["docs/*"],
    "require_approval": true
  }
}
```

Auditing a Hermes `plugin.yaml` directly:

```json
{
  "spec_yaml": "name: example-plugin\nversion: \"1.0.0\"\nprovides_tools:\n  - read_file\nprovides_hooks:\n  - pre_tool_call\nrequires_env: []\nconfig_schema:\n  enforcement_mode:\n    type: str\n    default: approve\n"
}
```

Checks evaluated by `lease_audit_owasp`:
1. `OWASP-LLM01` — Prompt injection directives and unsanitized prompt sinks
2. `OWASP-LLM02` — Insecure output handling sinks (DOM HTML, unsafe deserialization, raw SQL/shell sinks)
3. `OWASP-LLM05` — Unpinned package dependencies and floating/cleartext remote dependency URLs
4. `OWASP-LLM06` — Hardcoded credentials and wildcard environment inheritance
5. `OWASP-LLM07` — Excessive agency in tool schemas and overbroad admin permissions
6. `OWASP-LLM08` — Missing human-in-the-loop controls or explicit approval bypass flags
7. `AGENT-SSRF-01` — Cloud metadata, link-local/private SSRF targets, and external cleartext HTTP endpoints
8. `AGENT-SCOPE-01` — Wildcard (`*`, `0.0.0.0/0`), permanent, or missing scope bounds

---

## Error Codes

All tool handlers return structured JSON (`{"ok": true, ...}` or `{"ok": false, "error": {"code": "...", "message": "..."}}`) and never raise uncaught exceptions.

| Error Code | Meaning |
|---|---|
| `operator_required` | `lease_issue` was called while `allow_agent_issue` is `false`; includes `operator_command` for `/leases grant`. |
| `invalid_args` | Missing or malformed tool argument type or bounds. |
| `invalid_capability` | Capability not in `FS_READ`, `FS_WRITE`, `NET_EGRESS`, `SHELL_EXEC`, `DELEGATION`. |
| `invalid_ttl` | `ttl_s` is not an integer within `60`-`86400` seconds. |
| `invalid_scope` | Scope string is empty, too long, or contains control characters. |
| `lease_not_found` | `lease_revoke` could not locate the supplied `lease_id`. |
| `invalid_spec` | `lease_audit_owasp` received malformed JSON/YAML or a non-mapping spec. |
| `internal_error` | Unexpected runtime failure (redacted). |

---

## Security & Operational Disclosures (NousResearch Catalog Rule 13)

- **Local filesystem storage only**: Durable plugin state lives exclusively under `<HERMES_HOME>/plugin-data/capability-leases/`:
  - `signing.key`: A per-profile local 256-bit random HMAC-SHA256 integrity key generated lazily on first lease issuance via `secrets.token_hex(32)` and created atomically with `os.open(..., O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)` (no world-readable creation window). It signs `[lease_id, capability, scope, issued_at, expires_at, issued_by]` strictly for local lease integrity verification and is **not** an external API credential.
  - `leases.db`: SQLite WAL database created atomically with `0o600` permissions storing signed lease metadata (expired/revoked history pruned beyond 2,000 rows without evicting active leases) and compact, redacted audit telemetry (`audit_log` strictly capped at 5,000 rows, including lease `issued`, `issue_denied`, `renewed`, `revoked`, `db_quarantined`, `leased`, `unleased`, `approve_required`, `blocked`, and `completed` events).
- **Fail-closed corrupt-DB auto-quarantine**: Every SQLite open runs `PRAGMA integrity_check(1)`, and corruption `sqlite3.DatabaseError` exceptions during use are intercepted. If `leases.db` (or its `-wal`/`-shm` sidecars) is corrupted (for example after sudden power loss or truncated writes), the connection is closed, affected files are renamed to `<name>.corrupt.<utc_timestamp>` at `0o600`, and a clean empty ledger is initialized with a `db_quarantined` audit record. Because the recovered ledger contains zero active leases, `approve` and `enforce` modes fail closed and deny gated tools until a human operator explicitly grants a fresh lease via `/leases grant`.
- **Symlink defense & store self-protection**: Refuses symlinks on `plugin-data`, `plugin-data/capability-leases`, `signing.key`, `leases.db`, `leases.db-wal`, and `leases.db-shm` before reading, writing, or quarantining. Read-only queries (`/leases audit`, `lease_list`, `lease_verify`) never create directories or database files on a fresh `HERMES_HOME`. In `approve` and `enforce` modes, `pre_tool_call` blocks direct filesystem tool access (`read_file`, `write_file`, `patch`, `search_files`, etc.) to `plugin-data/capability-leases/` and fails closed if lease verification errors.
- **Zero writes to plugin install directory**: All writes target `<HERMES_HOME>/plugin-data/capability-leases/` resolved dynamically via `get_hermes_home()` / `mkdir_under_hermes_home()` (with full `ImportError` fallback).
- **Zero network access**: This plugin performs no outbound HTTP requests, telemetry uploads, or remote lookups.
- **Zero external credential access**: Never reads `.env` files, `auth.json`, external credential stores, host keyrings, or unrelated secret files. All persisted previews, notes, audit evidence, and error messages are redacted through `ctx.redact_text(..., force=True)` (when bound), built-in token/JWT/query-secret regexes, and Linux/macOS/Windows home-path scrubbing.
- **Human-in-the-loop invariant (Rule 12)**: Never auto-approves tool calls, never bypasses Hermes approval prompts, and never blocks unattended runs in default `audit` mode (`enforcement_mode: "audit"`, `allow_agent_issue: false`). In `approve` mode, unleased sensitive operations strictly escalate via `{"action": "approve", ...}`.
- **Agent revocation & issuance**: When `allow_agent_issue` is `false` (default), `lease_issue` returns `operator_required` in every mode and logs an `issue_denied` audit event. Agents may call `lease_revoke` to drop elevated leases early (least-privilege attenuation), and every revocation is logged with actor attribution in `audit_log`.

---

## Development

Run the test suite and linters from the repository root:

```bash
pytest -v
ruff check .
hermes plugins validate --install-deps --json .
hermes plugins doctor .
```

---

Engineered by Neal Frazier Tech (@1nc0gn30) • NullAI Platform
