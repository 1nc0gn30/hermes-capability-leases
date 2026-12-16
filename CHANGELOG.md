# Changelog

All notable changes to `hermes-capability-leases` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.1] - 2026-12-16

### Security
- **Eliminated `fnmatch` ReDoS in `_glob_match`**: Removed `import fnmatch` completely and replaced the `fnmatch.fnmatchcase` character-class fallback with a 100% pure-Python `O(N * M)` tokenized two-pointer glob matcher supporting `*`, `?`, and POSIX `[abc]` / `[a-z]` / `[!a-z]` / `[^a-z]` character classes (including leading literal `]`, unclosed `[` as literal `[`, leading/trailing literal `-`, and safe empty handling of reversed ranges) with zero regex calls and zero polynomial/exponential backtracking.
- **Linear-time redaction & bounded regex hygiene**: Replaced the multi-line PEM block regex with a strict `O(N)` linear-time scanner (`_redact_pem_blocks`), replaced `_V4A_PATCH_PATH_RE` with a zero-regex linear-time V4A patch path extractor (`_extract_v4a_patch_paths`), capped `sanitize_preview` input length, and enforced bounded quantifiers across every constant regex in `broker.py`.
- **Anti-smuggling & fail-closed hardening**:
  - Closed decoy-key multi-target smuggling vectors in `classify_tool_call_targets` (`patch` with decoy `path` + V4A `patch`, `move_file`/`rename_file` source + destination, `web_extract` `url` + `urls`, `browser_*` `url` + `code`, `skill_manage` `name` + `operations`, and `delegate_task` `goal` + `tasks`).
  - Added percent-decoded (`unquote`) URL path normalization in `_match_url_scope` and `validate_scope` to block `%2e%2e` traversal sequences.
  - Extended narrow `SHELL_EXEC` chain defense with process-substitution tokens (`<(` and `>(`).
  - Made `pre_tool_call` strictly fail-closed in `approve` and `enforce` modes if tool classification raises an unexpected error, and tightened SQLite `-wal`/`-shm` sidecars to `0o600`.
  - Added a visited-node cap (`MAX_SPEC_NODES = 50_000`) to `_check_nesting_depth` to block DAG expansion bombs, capped `_parse_yaml_subset` input length directly, and replaced `O(U^2)` URL deduplication in `audit_owasp` with a `set`.

### Added
- Regression tests verifying `< 50ms` linear-time execution on adversarial 8-star and 12-star character-class ReDoS glob payloads, POSIX character-class edge cases, zero `fnmatch` import in `broker.py`, decoy-key multi-target smuggling defenses, `%2e%2e` URL traversal blocking, linear-time PEM redaction, and DAG bomb rejection.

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
