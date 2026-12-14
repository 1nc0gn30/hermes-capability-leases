---
name: capability-leases
description: "Inspect time-bounded HMAC-SHA256 capability leases, guide operator grants, and run offline OWASP LLM & Agentic manifest security audits."
version: "1.1.0"
author: "Neal Frazier Tech (@1nc0gn30)"
---

# Capability Leases Skill

Use the `capability_leases` toolset to inspect active capability leases, verify scoped authorizations before sensitive operations, and audit agent/MCP/plugin manifests against OWASP LLM & Agentic security controls.

## Capabilities Governed

| Capability | Typical Tool Surface | Sensitive |
|---|---|---|
| `FS_READ` | `read_file`, `search_files`, `list_dir`, `skill_view`, `skills_list` | No (audit-logged only; internal lease store protected in `approve`/`enforce`) |
| `FS_WRITE` | `write_file`, `patch` (including V4A patches), `edit_file`, `delete_file`, `skill_manage` | Yes |
| `NET_EGRESS` | `web_search`, `web_extract`, `browser_exec`, `browser_cdp`, `browser_vault`, `x_search`, HTTP requests | Yes |
| `SHELL_EXEC` | `terminal`, `process_manage`, `execute_code`, `computer_use`, shell execution | Yes |
| `DELEGATION` | `delegate_task`, `cronjob_manage`, subagent spawning | Yes |

## Operating Workflow

1. **Inspect active leases first** using `lease_list` or verify a specific lease against a target path, host, or command with `lease_verify`. Read-only inspection tools (`lease_verify`, `lease_list`, `lease_audit_owasp`) are always exempt from capability gating.
2. **Respect human-in-the-loop governance**:
   - In `approve` mode, unleased sensitive tool calls escalate to Hermes's human approval gate.
   - In `enforce` mode, unleased sensitive tool calls are blocked until a valid scoped lease is active.
   - When `allow_agent_issue` is `false` (the default), `lease_issue` returns `operator_required`. Do not attempt to bypass this gate; clearly ask the human operator to grant a narrow, time-bounded lease via:
     `/leases grant <CAPABILITY> <ttl_s> [scope]`
   - Operators can also extend active leases via `/leases renew <lease_id> <extra_seconds>` and inspect recent audit telemetry via `/leases audit [limit]`.
3. **Prefer narrow scopes and short TTLs**:
   - Recommend explicit path globs (for example `src/*`), domain globs (`*.github.com`), or narrow command prefixes rather than `*`. Note that path traversal (`..`), URL host spoofing, and unpermitted shell chaining (`&&`, `;`, `|`, `$(...)`) are rejected by scope matching.
   - Never attempt to read or edit `plugin-data/capability-leases/` (`signing.key` or `leases.db`) directly; always use `lease_list` and `lease_verify`.
   - Use `lease_revoke` immediately once a temporary elevated task finishes.
4. **Audit manifests before adopting third-party specs**:
   - Run `lease_audit_owasp` on declarative JSON specs or Hermes `plugin.yaml` text (`spec_yaml`) to obtain a 0-100 score, A-F grade, extracted manifest inventory, and concrete remediations across 8 offline checks.
