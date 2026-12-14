# Changelog

All notable changes to `hermes-capability-leases` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-14

### Added
- **Fail-closed SQLite corrupt-DB auto-quarantine**: Runs `PRAGMA integrity_check(1)` on ledger open and intercepts corruption `sqlite3.DatabaseError` exceptions during use. Corrupt `leases.db` (plus optional `-wal` and `-shm` sidecars) are closed, renamed to `<name>.corrupt.<utc_timestamp>` at `0o600`, and replaced with a clean empty ledger recording a `db_quarantined` audit event. In `approve` and `enforce` modes, gated tools fail closed until a human operator explicitly grants a fresh lease.
- **Operator `/leases renew <lease_id> <extra_seconds>` subcommand**: Extends active, non-revoked, non-expired, HMAC-valid leases by bounded positive durations capped at `max_ttl_seconds` (`86400` s remaining TTL), recomputes and persists the HMAC-SHA256 signature, and records a `renewed` audit event. Rejects expired, revoked, tampered, unknown, non-positive, and over-cap renewals.
- **Operator `/leases audit [limit]` subcommand**: Read-only display of recent redacted ledger audit entries (`1`-`50`, default `10`). Creates zero directories or database files when invoked against a fresh `HERMES_HOME`.
- **Direct Hermes `plugin.yaml` auditing in `lease_audit_owasp`**: Added a zero-dependency stdlib YAML-subset parser (`spec_yaml` parameter and string auto-detection) extracting plugin name, declared tools (`provides_tools`), hooks (`provides_hooks`), commands (`provides_commands`), network/filesystem/shell/delegation capabilities, `requires_env`, `pip_dependencies`, and `config_schema` keys & defaults for OWASP LLM & Agentic risk scoring.
- **Security & release documentation**: Added `SECURITY.md`, `CHANGELOG.md`, embedded `docs/banner.png` in `README.md`, and added `__version__ = "1.1.0"`.
- **Expanded test coverage**: Added tests for corrupt-DB auto-quarantine + fail-closed `approve`/`enforce` behavior, `/leases renew`, `/leases audit` (including fresh-home zero-creation verification), `lease_audit_owasp` on real `plugin.yaml` manifests, hot-reload (`register` -> `on_unload` -> `register`), multi-profile `HERMES_HOME` switching, and multi-thread concurrency.

### Fixed
- **CI validation workflow**: Fixed invalid `plugin-path:` input to `path:` on `NousResearch/hermes-agent/.github/actions/plugin-validate@main` and upgraded `actions/checkout@v7` and `actions/setup-python@v7`.
- **Read-only ledger hygiene**: Read-only broker queries (`get_audit_log`, `list_leases`, `verify_lease`, `revoke_lease`, `renew_lease`) no longer create `plugin-data/capability-leases/` or `leases.db` on a fresh `HERMES_HOME`, while preserving symlink refusal on all storage paths.

## [1.0.0] - 2026-04-01

### Added
- Initial release of `hermes-capability-leases` (Python 3.10+ stdlib-only, `manifest_version: 2`, `host_ready: true`).
- Time-bounded HMAC-SHA256 capability lease broker (`FS_READ`, `FS_WRITE`, `NET_EGRESS`, `SHELL_EXEC`, `DELEGATION`) with atomic `0o600` `signing.key` and SQLite WAL `leases.db` under `<HERMES_HOME>/plugin-data/capability-leases/`.
- Five tools in toolset `capability_leases`: `lease_issue`, `lease_verify`, `lease_revoke`, `lease_list`, and `lease_audit_owasp`.
- `pre_tool_call` and `post_tool_call` hooks supporting `audit`, `approve` (human-in-the-loop escalation), and `enforce` (fail-closed block) modes with anti-bypass path normalization, URL host matching, shell chaining protection, multi-target batch checks, and internal store self-protection.
- Operator `/leases` slash command (`list`, `grant`, `revoke`, `mode`, `help`) and bundled `capability-leases` skill.
- Offline 8-check OWASP LLM & Agentic manifest auditor (`OWASP-LLM01`, `LLM02`, `LLM05`, `LLM06`, `LLM07`, `LLM08`, `AGENT-SSRF-01`, `AGENT-SCOPE-01`).
