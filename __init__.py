"""Hermes Capability Leases plugin entry point.

Registers:
- 5 tools in toolset ``capability_leases``:
  ``lease_issue``, ``lease_verify``, ``lease_revoke``, ``lease_list``, ``lease_audit_owasp``
- 2 hooks: ``pre_tool_call`` and ``post_tool_call``
- Slash command: ``/leases`` for direct human-operator lease management
- Skill: ``capability-leases``
"""

from __future__ import annotations

import json
import shlex
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from . import broker, schemas, tools

__version__ = "1.1.1"

_STATE_LOCK = threading.RLock()
_ACTIVE_CTX: Any = None
_INFLIGHT_CALLS: dict[str, dict[str, Any]] = {}
_MAX_INFLIGHT = 256
_MAX_SLASH_CMD_LEN = 1024


def _get_ctx() -> Any:
    with _STATE_LOCK:
        return _ACTIVE_CTX


def _inflight_key(tool_name: str, tool_call_id: str) -> str:
    if isinstance(tool_call_id, str) and tool_call_id.strip():
        return tool_call_id.strip()
    return f"tool:{tool_name}"


def _record_inflight(key: str, entry: dict[str, Any]) -> None:
    with _STATE_LOCK:
        if len(_INFLIGHT_CALLS) >= _MAX_INFLIGHT:
            oldest = next(iter(_INFLIGHT_CALLS), None)
            if oldest is not None:
                _INFLIGHT_CALLS.pop(oldest, None)
        _INFLIGHT_CALLS[key] = entry


def _pop_inflight(key: str) -> dict[str, Any] | None:
    with _STATE_LOCK:
        return _INFLIGHT_CALLS.pop(key, None)


def _safe_record_audit(**kwargs: Any) -> None:
    """Persist an audit row without letting logging failures disrupt tool verdicts."""
    try:
        broker.record_audit_event(**kwargs)
    except Exception:
        pass


def _on_pre_tool_call(
    tool_name: str = "",
    args: Any = None,
    tool_call_id: str = "",
    **kwargs: Any,
) -> Optional[dict[str, str]]:
    """Classify tool calls, check active HMAC-signed leases, and enforce configured mode.

    - ``audit`` (default): logs verdict and returns ``None``.
    - ``approve``: returns ``{"action": "approve", ...}`` for unleased sensitive capabilities,
      strictly escalating to Hermes's human approval gate (never auto-approves).
    - ``enforce``: blocks unleased sensitive capabilities with ``{"action": "block", ...}``.

    In ``approve`` and ``enforce`` modes:
    - Direct filesystem tool access to ``plugin-data/capability-leases/`` (``signing.key`` or
      ``leases.db``) is always blocked to prevent key exfiltration or ledger tampering.
    - Every target in multi-target calls (e.g., ``web_extract.urls``, V4A ``patch``,
      ``delegate_task.tasks``) must match a valid lease.
    - Store/verification errors (e.g., symlink tampering) fail closed rather than allowing
      unverified sensitive execution.
    """
    ctx = _get_ctx()
    settings = tools.get_settings(ctx)
    mode = settings["enforcement_mode"]
    default_ttl = settings["default_ttl_s"]
    try:
        capability, targets = broker.classify_tool_call_targets(tool_name, args)
        if capability is None:
            return None
    except Exception as exc:
        if mode == "audit":
            return None
        err_preview = broker.sanitize_preview(str(exc), max_len=120, ctx=ctx) or "classification error"
        safe_tool = broker.sanitize_preview(tool_name, max_len=64, ctx=ctx) or "unknown"
        if mode == "approve":
            return {
                "action": "approve",
                "rule_key": f"capability-leases:UNKNOWN:{safe_tool}",
                "message": (
                    f"Capability classification failed for {safe_tool} ({err_preview}); "
                    "human approval required."
                ),
            }
        return {
            "action": "block",
            "message": f"Blocked: capability classification failed for {safe_tool} ({err_preview}).",
        }

    primary_target = targets[0] if targets else "*"
    target_preview = broker.sanitize_preview(primary_target, ctx=ctx) or "*"

    # Self-protection: prevent direct filesystem tool access to signing.key / leases.db.
    if capability in {"FS_READ", "FS_WRITE"} and any(
        broker.is_protected_store_path(t) for t in targets
    ):
        if mode in {"approve", "enforce"}:
            _safe_record_audit(
                tool_name=tool_name,
                capability=capability,
                target=primary_target,
                lease_id=None,
                verdict="store_blocked",
                mode=mode,
                ctx=ctx,
            )
            return {
                "action": "block",
                "message": (
                    "Blocked: direct filesystem access to capability-leases internal storage "
                    "(signing.key / leases.db) is prohibited. Use lease_list or lease_verify instead."
                ),
            }
        _safe_record_audit(
            tool_name=tool_name,
            capability=capability,
            target=primary_target,
            lease_id=None,
            verdict="store_access_audit",
            mode=mode,
            ctx=ctx,
        )
        return None

    try:
        matched, failing_target = broker.find_matching_lease_for_targets(capability, targets)
    except Exception as exc:
        err_preview = broker.sanitize_preview(str(exc), max_len=120, ctx=ctx) or "storage error"
        if mode == "audit" or capability not in broker.SENSITIVE_CAPABILITIES:
            return None
        if mode == "approve":
            return {
                "action": "approve",
                "rule_key": f"capability-leases:{capability}:{tool_name}",
                "message": (
                    f"Capability lease verification failed for {capability} ({err_preview}); "
                    "human approval required."
                ),
            }
        return {
            "action": "block",
            "message": f"Blocked: capability lease verification failed for {capability} ({err_preview}).",
        }

    if matched is not None:
        lease_id = str(matched["lease_id"])
        _safe_record_audit(
            tool_name=tool_name,
            capability=capability,
            target=primary_target,
            lease_id=lease_id,
            verdict="leased",
            mode=mode,
            ctx=ctx,
        )
        _record_inflight(
            _inflight_key(tool_name, tool_call_id),
            {
                "started_monotonic": time.monotonic(),
                "tool_name": tool_name,
                "capability": capability,
                "target": primary_target,
                "lease_id": lease_id,
                "mode": mode,
            },
        )
        return None

    unleased_target = failing_target if failing_target is not None else primary_target
    unleased_preview = broker.sanitize_preview(unleased_target, ctx=ctx) or target_preview

    # No active matching lease
    if mode == "audit" or capability not in broker.SENSITIVE_CAPABILITIES:
        _safe_record_audit(
            tool_name=tool_name,
            capability=capability,
            target=unleased_target,
            lease_id=None,
            verdict="unleased",
            mode=mode,
            ctx=ctx,
        )
        _record_inflight(
            _inflight_key(tool_name, tool_call_id),
            {
                "started_monotonic": time.monotonic(),
                "tool_name": tool_name,
                "capability": capability,
                "target": unleased_target,
                "lease_id": None,
                "mode": mode,
            },
        )
        return None

    if mode == "approve":
        _safe_record_audit(
            tool_name=tool_name,
            capability=capability,
            target=unleased_target,
            lease_id=None,
            verdict="approve_required",
            mode=mode,
            ctx=ctx,
        )
        _record_inflight(
            _inflight_key(tool_name, tool_call_id),
            {
                "started_monotonic": time.monotonic(),
                "tool_name": tool_name,
                "capability": capability,
                "target": unleased_target,
                "lease_id": None,
                "mode": mode,
            },
        )
        return {
            "action": "approve",
            "rule_key": f"capability-leases:{capability}:{tool_name}",
            "message": (
                f"No active capability lease for {capability} on {unleased_preview}. "
                f"Grant via /leases grant {capability} {default_ttl} or approve once."
            ),
        }

    # mode == "enforce"
    _safe_record_audit(
        tool_name=tool_name,
        capability=capability,
        target=unleased_target,
        lease_id=None,
        verdict="blocked",
        mode=mode,
        ctx=ctx,
    )
    return {
        "action": "block",
        "message": (
            f"Blocked: no active capability lease for {capability} on {unleased_preview}. "
            f"Ask the human operator to grant via /leases grant {capability} {default_ttl}."
        ),
    }


def _derive_result_status(result: Any, status: Any, error_type: Any) -> str:
    if isinstance(status, str):
        low_status = status.strip().lower()
        if low_status in {"blocked", "denied"}:
            return "blocked"
        if low_status in {"error", "failed"}:
            return "error"
    if isinstance(error_type, str) and error_type.strip():
        return "error"
    if isinstance(result, str) and result.strip().startswith("{"):
        try:
            parsed = json.loads(result)
            if isinstance(parsed, dict):
                if parsed.get("ok") is False or "error" in parsed:
                    return "error"
        except Exception:
            pass
    return "ok"


def _on_post_tool_call(
    tool_name: str = "",
    args: Any = None,
    result: Any = None,
    tool_call_id: str = "",
    duration_ms: Any = None,
    status: str = "",
    error_type: str = "",
    **kwargs: Any,
) -> None:
    """Record compact, redacted completion duration/status telemetry for lease utilization."""
    try:
        ctx = _get_ctx()
        inflight = _pop_inflight(_inflight_key(tool_name, tool_call_id))
        hermes_duration = (
            duration_ms
            if isinstance(duration_ms, int) and not isinstance(duration_ms, bool) and duration_ms >= 0
            else None
        )
        if inflight is not None:
            computed_ms = max(0, int((time.monotonic() - inflight["started_monotonic"]) * 1000))
            final_duration_ms = hermes_duration if hermes_duration is not None else computed_ms
            capability = inflight["capability"]
            target = inflight["target"]
            lease_id = inflight["lease_id"]
            mode = inflight["mode"]
        else:
            capability, target = broker.classify_tool_call(tool_name, args)
            if capability is None:
                return None
            final_duration_ms = hermes_duration
            lease_id = None
            mode = tools.get_settings(ctx)["enforcement_mode"]

        outcome = _derive_result_status(result, status, error_type)
        _safe_record_audit(
            tool_name=tool_name,
            capability=capability,
            target=target,
            lease_id=lease_id,
            verdict="completed",
            mode=mode,
            duration_ms=final_duration_ms,
            status=outcome,
            ctx=ctx,
        )
    except Exception:
        return None
    return None


def _format_help() -> str:
    caps = ", ".join(broker.CAPABILITIES)
    return (
        "Capability Leases — Operator Commands\n"
        "  /leases [list [all]]                    List active leases (or all) & audit summary\n"
        "  /leases grant <CAP> <ttl_s> [scope]     Grant a signed lease (TTL 60-86400s)\n"
        "  /leases renew <lease_id> <extra_s>      Extend an active lease (capped at 86400s)\n"
        "  /leases revoke <lease_id>               Immediately revoke a lease\n"
        "  /leases audit [limit]                   Show recent audit log entries (1-50, default 10)\n"
        "  /leases mode                            Show current enforcement mode & settings\n"
        "  /leases help                            Show this help message\n"
        f"Capabilities: {caps}"
    )


def _handle_leases_command(raw_args: str = "", **kwargs: Any) -> str:
    """In-session operator slash command ``/leases``."""
    ctx = _get_ctx()
    try:
        arg_text = raw_args if isinstance(raw_args, str) else str(raw_args or "")
        if len(arg_text) > _MAX_SLASH_CMD_LEN:
            return f"Invalid arguments: command exceeds {_MAX_SLASH_CMD_LEN} characters."
        try:
            tokens = shlex.split(arg_text)
        except ValueError as exc:
            return f"Invalid arguments: {exc}\n\n{_format_help()}"

        settings = tools.get_settings(ctx)
        sub = tokens[0].lower() if tokens else "list"

        if sub in {"help", "-h", "--help"}:
            return _format_help()

        if sub == "mode":
            return (
                f"enforcement_mode: {settings['enforcement_mode']}\n"
                f"default_ttl_s: {settings['default_ttl_s']}\n"
                f"allow_agent_issue: {str(settings['allow_agent_issue']).lower()}\n"
                "Configure via Hermes plugin settings: "
                "plugins.entries.capability-leases.settings.{enforcement_mode,default_ttl_s,allow_agent_issue}"
            )

        if sub == "list":
            show_all = len(tokens) > 1 and tokens[1].lower() in {"all", "--all", "-a"}
            data = broker.list_leases(active_only=not show_all, limit=25, audit_limit=5)
            lines = [
                f"Capability Leases (mode={settings['enforcement_mode']}, "
                f"showing={'all' if show_all else 'active only'}: {data['count']}/{data['total_stored']})"
            ]
            if not data["leases"]:
                lines.append("  (no matching leases)")
            else:
                for item in data["leases"]:
                    lines.append(
                        f"  - {item['lease_id']} | {item['capability']} | scope={item['scope']} | "
                        f"status={item['status']} | ttl_left={item['ttl_remaining_s']}s | by={item['issued_by']}"
                    )
            counts = data["audit_summary"]["counts_by_verdict"]
            if counts:
                summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
                lines.append(f"Audit events ({data['audit_summary']['total_events']}): {summary}")
            return "\n".join(lines)

        if sub == "grant":
            if len(tokens) < 3:
                return (
                    "Usage: /leases grant <CAP> <ttl_s> [scope]\n"
                    f"Example: /leases grant FS_WRITE {settings['default_ttl_s']} src/*"
                )
            cap = broker.normalize_capability(tokens[1])
            if cap is None:
                return f"Unknown capability {tokens[1]!r}. Choose one of: {', '.join(broker.CAPABILITIES)}."
            try:
                ttl_s = int(tokens[2])
                broker.validate_ttl(ttl_s)
            except ValueError:
                return (
                    f"Invalid ttl_s {tokens[2]!r}. Must be an integer between "
                    f"{broker.MIN_TTL_S} and {broker.MAX_TTL_S}."
                )
            scope = " ".join(tokens[3:]) if len(tokens) >= 4 else "*"
            try:
                lease = broker.issue_lease(
                    capability=cap,
                    ttl_s=ttl_s,
                    scope=scope,
                    issued_by="operator",
                    note="operator slash grant",
                    ctx=ctx,
                )
            except ValueError as exc:
                return f"Grant failed: {broker.redact_text(str(exc), ctx=ctx)}"
            return (
                f"Granted {lease['lease_id']} | {lease['capability']} | "
                f"scope={lease['scope']} | ttl={lease['ttl_s']}s | expires_at={lease['expires_at']}"
            )

        if sub == "renew":
            if len(tokens) != 3:
                return "Usage: /leases renew <lease_id> <extra_seconds>"
            try:
                extra_s = int(tokens[2])
            except ValueError:
                return (
                    f"Invalid extra_seconds {tokens[2]!r}. Must be a positive integer "
                    f"between 1 and {broker.MAX_TTL_SECONDS}."
                )
            try:
                res = broker.renew_lease(
                    tokens[1],
                    extra_s,
                    max_ttl_seconds=broker.MAX_TTL_SECONDS,
                    renewed_by="operator",
                    ctx=ctx,
                )
            except ValueError as exc:
                return f"Renew failed: {broker.redact_text(str(exc), ctx=ctx)}"
            if not res.get("found"):
                return f"Lease not found: {broker.sanitize_preview(tokens[1], max_len=64, ctx=ctx)}"
            if not res.get("renewed"):
                reason = res.get("status") or res.get("reason") or "invalid"
                return f"Cannot renew lease {res['lease_id']}: lease is {reason}."
            return (
                f"Renewed {res['lease_id']} | {res['capability']} | scope={res['scope']} | "
                f"+{res['extra_seconds']}s | ttl_left={res['ttl_remaining_s']}s | "
                f"expires_at={res['expires_at']}"
            )

        if sub == "audit":
            if len(tokens) > 2:
                return f"Usage: /leases audit [limit] (1-{broker.MAX_AUDIT_CMD_LIMIT})"
            limit = broker.DEFAULT_AUDIT_CMD_LIMIT
            if len(tokens) == 2:
                try:
                    limit = int(tokens[1])
                except ValueError:
                    return (
                        f"Invalid limit {tokens[1]!r}. Must be an integer between "
                        f"1 and {broker.MAX_AUDIT_CMD_LIMIT}."
                    )
                if limit < 1 or limit > broker.MAX_AUDIT_CMD_LIMIT:
                    return (
                        f"Invalid limit {limit}. Must be an integer between "
                        f"1 and {broker.MAX_AUDIT_CMD_LIMIT}."
                    )
            audit_data = broker.get_audit_log(limit=limit)
            events = audit_data["events"]
            total_events = audit_data["total_events"]
            counts = audit_data["counts_by_verdict"]
            header = f"Capability Leases — Audit Log (showing {len(events)}/{total_events})"
            if counts:
                verdict_summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
                header = f"{header} | {verdict_summary}"
            lines = [header]
            if not events:
                lines.append("  (no audit entries recorded)")
            else:
                for ev in events:
                    ts_iso = datetime.fromtimestamp(ev["ts"], tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                    lease_disp = ev["lease_id"] or "-"
                    parts = [
                        f"  - {ts_iso}",
                        str(ev["verdict"]),
                        str(ev["capability"]),
                        f"tool={ev['tool_name']}",
                        f"target={ev['target_preview'] or '*'}",
                        f"lease={lease_disp}",
                        f"mode={ev['mode']}",
                    ]
                    if ev["duration_ms"] is not None:
                        parts.append(f"dur={ev['duration_ms']}ms")
                    if ev["status"]:
                        parts.append(f"status={ev['status']}")
                    lines.append(" | ".join(parts))
            return "\n".join(lines)

        if sub == "revoke":
            if len(tokens) < 2:
                return "Usage: /leases revoke <lease_id>"
            try:
                res = broker.revoke_lease(tokens[1], revoked_by="operator", ctx=ctx)
            except ValueError as exc:
                return f"Revoke failed: {broker.redact_text(str(exc), ctx=ctx)}"
            if not res.get("found"):
                return f"Lease not found: {broker.sanitize_preview(tokens[1], max_len=64, ctx=ctx)}"
            if res.get("already_revoked"):
                return f"Lease {res['lease_id']} was already revoked at {res['revoked_at']}."
            return f"Revoked lease {res['lease_id']} ({res['capability']} scope={res['scope']})."

        return f"Unknown subcommand {sub!r}.\n\n{_format_help()}"
    except Exception as exc:
        return f"Error running /leases: {broker.redact_text(str(exc), ctx=ctx)}"


def _on_unload() -> None:
    global _ACTIVE_CTX
    with _STATE_LOCK:
        _ACTIVE_CTX = None
        _INFLIGHT_CALLS.clear()
    broker.unbind_context()


def register(ctx: Any) -> None:
    """Register tools, hooks, operator slash command, skill, and unload cleanup."""
    global _ACTIVE_CTX
    with _STATE_LOCK:
        _ACTIVE_CTX = ctx
        _INFLIGHT_CALLS.clear()
    broker.bind_context(ctx)

    ctx.register_tool(
        name="lease_issue",
        toolset=tools.TOOLSET_NAME,
        schema=schemas.LEASE_ISSUE_SCHEMA,
        handler=tools.make_lease_issue_handler(_get_ctx),
        description="Issue a signed time-bounded capability lease (operator-gated by default).",
    )
    ctx.register_tool(
        name="lease_verify",
        toolset=tools.TOOLSET_NAME,
        schema=schemas.LEASE_VERIFY_SCHEMA,
        handler=tools.make_lease_verify_handler(_get_ctx),
        description="Verify an HMAC-SHA256 capability lease against a capability and scope target.",
    )
    ctx.register_tool(
        name="lease_revoke",
        toolset=tools.TOOLSET_NAME,
        schema=schemas.LEASE_REVOKE_SCHEMA,
        handler=tools.make_lease_revoke_handler(_get_ctx),
        description="Immediately revoke a capability lease by ID.",
    )
    ctx.register_tool(
        name="lease_list",
        toolset=tools.TOOLSET_NAME,
        schema=schemas.LEASE_LIST_SCHEMA,
        handler=tools.make_lease_list_handler(_get_ctx),
        description="List capability leases with HMAC status and recent redacted audit summary.",
    )
    ctx.register_tool(
        name="lease_audit_owasp",
        toolset=tools.TOOLSET_NAME,
        schema=schemas.LEASE_AUDIT_OWASP_SCHEMA,
        handler=tools.make_lease_audit_owasp_handler(_get_ctx),
        description="Run an 8-check offline OWASP LLM & Agentic manifest security audit.",
    )

    ctx.register_hook("pre_tool_call", _on_pre_tool_call)
    ctx.register_hook("post_tool_call", _on_post_tool_call)

    register_cmd = getattr(ctx, "register_command", None)
    if callable(register_cmd):
        register_cmd(
            "leases",
            _handle_leases_command,
            description="Inspect, grant, renew, revoke, or audit time-bounded HMAC-SHA256 capability leases.",
            args_hint=(
                "[list | grant <CAP> <ttl_s> [scope] | renew <id> <extra_s> | "
                "revoke <id> | audit [limit] | mode | help]"
            ),
        )

    register_skill = getattr(ctx, "register_skill", None)
    skill_path = Path(__file__).parent / "skills" / "capability-leases" / "SKILL.md"
    if callable(register_skill) and skill_path.exists():
        register_skill(
            "capability-leases",
            skill_path,
            description="Time-bounded HMAC-SHA256 capability leases and OWASP manifest auditing.",
        )

    on_unload = getattr(ctx, "on_unload", None)
    if callable(on_unload):
        on_unload(_on_unload)
