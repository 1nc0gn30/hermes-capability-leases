"""Tool handlers for the capability_leases Hermes plugin toolset.

Every handler takes ``(args: dict, **kwargs) -> str``, returns a JSON envelope
``{"ok": True, ...}`` or ``{"ok": False, "error": {"code": ..., "message": ...}}``,
and never raises an unhandled exception.
"""

from __future__ import annotations

import json
from typing import Any

from . import broker

TOOLSET_NAME = "capability_leases"
MAX_MANIFEST_NAME_LEN = 128


def get_settings(ctx: Any = None) -> dict[str, Any]:
    """Read plugin settings safely via ``ctx.get_config`` with strict defaults."""
    mode = "audit"
    default_ttl_s = broker.DEFAULT_TTL_S
    allow_agent_issue = False

    get_cfg = getattr(ctx, "get_config", None)
    if callable(get_cfg):
        try:
            raw_mode = get_cfg("enforcement_mode", "audit")
            if isinstance(raw_mode, str) and raw_mode.strip().lower() in broker.VALID_MODES:
                mode = raw_mode.strip().lower()
        except Exception:
            pass
        try:
            raw_ttl = get_cfg("default_ttl_s", broker.DEFAULT_TTL_S)
            if isinstance(raw_ttl, int) and not isinstance(raw_ttl, bool):
                if broker.MIN_TTL_S <= raw_ttl <= broker.MAX_TTL_S:
                    default_ttl_s = raw_ttl
        except Exception:
            pass
        try:
            raw_allow = get_cfg("allow_agent_issue", False)
            if isinstance(raw_allow, bool):
                allow_agent_issue = raw_allow
        except Exception:
            pass

    return {
        "enforcement_mode": mode,
        "default_ttl_s": default_ttl_s,
        "allow_agent_issue": allow_agent_issue,
    }


def _ok(payload: dict[str, Any]) -> str:
    return json.dumps({"ok": True, **payload}, ensure_ascii=False)


def _err(code: str, message: str, *, ctx: Any = None, **extra: Any) -> str:
    err_obj: dict[str, Any] = {
        "code": code,
        "message": broker.redact_text(message, ctx=ctx),
    }
    if extra:
        err_obj.update(extra)
    return json.dumps({"ok": False, "error": err_obj}, ensure_ascii=False)


def make_lease_issue_handler(ctx_getter):
    def handle_lease_issue(args: dict[str, Any], **kwargs: Any) -> str:
        ctx = ctx_getter()
        try:
            if not isinstance(args, dict):
                return _err("invalid_args", "Arguments must be a JSON object.", ctx=ctx)
            settings = get_settings(ctx)
            raw_cap = args.get("capability")
            cap = broker.normalize_capability(raw_cap)
            if cap is None:
                return _err(
                    "invalid_capability",
                    f"Unsupported capability {raw_cap!r}. Expected one of: {', '.join(broker.CAPABILITIES)}.",
                    ctx=ctx,
                )

            ttl_val = args.get("ttl_s", settings["default_ttl_s"])
            try:
                ttl_s = broker.validate_ttl(ttl_val)
            except ValueError as exc:
                return _err("invalid_ttl", str(exc), ctx=ctx)

            try:
                scope = broker.validate_scope(args.get("scope", "*"))
            except ValueError as exc:
                return _err("invalid_scope", str(exc), ctx=ctx)

            if not settings["allow_agent_issue"]:
                mode = settings["enforcement_mode"]
                try:
                    broker.record_audit_event(
                        tool_name="lease_issue",
                        capability=cap,
                        target=scope,
                        lease_id=None,
                        verdict="issue_denied",
                        mode=mode,
                        status="operator_required",
                        ctx=ctx,
                    )
                except Exception:
                    pass
                grant_cmd = f"/leases grant {cap} {ttl_s}" + (f" {scope}" if scope != "*" else "")
                return _err(
                    "operator_required",
                    (
                        f"Agent lease self-issuance is disabled (allow_agent_issue=false, "
                        f"enforcement_mode={mode}). Ask the human operator to run: {grant_cmd}"
                    ),
                    ctx=ctx,
                    operator_command=grant_cmd,
                    enforcement_mode=mode,
                )

            note = args.get("note", "")
            if note is not None and not isinstance(note, str):
                return _err("invalid_args", "note must be a string.", ctx=ctx)

            lease = broker.issue_lease(
                capability=cap,
                ttl_s=ttl_s,
                scope=scope,
                issued_by="agent",
                note=note or "",
                ctx=ctx,
            )
            return _ok({"lease": lease, "enforcement_mode": settings["enforcement_mode"]})
        except Exception as exc:
            return _err("internal_error", f"lease_issue failed: {exc}", ctx=ctx)

    return handle_lease_issue


def make_lease_verify_handler(ctx_getter):
    def handle_lease_verify(args: dict[str, Any], **kwargs: Any) -> str:
        ctx = ctx_getter()
        try:
            if not isinstance(args, dict):
                return _err("invalid_args", "Arguments must be a JSON object.", ctx=ctx)
            try:
                lease_id = broker.validate_lease_id(args.get("lease_id"))
            except ValueError as exc:
                return _err("invalid_args", str(exc), ctx=ctx)

            capability = args.get("capability")
            if capability is not None and broker.normalize_capability(capability) is None:
                return _err(
                    "invalid_capability",
                    f"Unsupported capability {capability!r}. Expected one of: {', '.join(broker.CAPABILITIES)}.",
                    ctx=ctx,
                )

            target = args.get("target")
            if target is not None:
                if not isinstance(target, str):
                    return _err("invalid_args", "target must be a string when provided.", ctx=ctx)
                if len(target) > broker.MAX_TARGET_MATCH_LEN:
                    return _err(
                        "invalid_args",
                        f"target exceeds maximum length of {broker.MAX_TARGET_MATCH_LEN} characters.",
                        ctx=ctx,
                    )

            result = broker.verify_lease(
                lease_id=lease_id,
                capability=capability,
                target=target,
            )
            return _ok({"verification": result})
        except Exception as exc:
            return _err("internal_error", f"lease_verify failed: {exc}", ctx=ctx)

    return handle_lease_verify


def make_lease_revoke_handler(ctx_getter):
    def handle_lease_revoke(args: dict[str, Any], **kwargs: Any) -> str:
        ctx = ctx_getter()
        try:
            if not isinstance(args, dict):
                return _err("invalid_args", "Arguments must be a JSON object.", ctx=ctx)
            try:
                lease_id = broker.validate_lease_id(args.get("lease_id"))
            except ValueError as exc:
                return _err("invalid_args", str(exc), ctx=ctx)

            result = broker.revoke_lease(lease_id, revoked_by="agent", ctx=ctx)
            if not result.get("found"):
                return _err("lease_not_found", f"No lease found with id {lease_id!r}.", ctx=ctx)
            return _ok({"revocation": result})
        except Exception as exc:
            return _err("internal_error", f"lease_revoke failed: {exc}", ctx=ctx)

    return handle_lease_revoke


def make_lease_list_handler(ctx_getter):
    def handle_lease_list(args: dict[str, Any], **kwargs: Any) -> str:
        ctx = ctx_getter()
        try:
            if args is None:
                args = {}
            if not isinstance(args, dict):
                return _err("invalid_args", "Arguments must be a JSON object.", ctx=ctx)

            active_only = args.get("active_only", True)
            if not isinstance(active_only, bool):
                return _err("invalid_args", "active_only must be a boolean.", ctx=ctx)

            capability = args.get("capability")
            if capability is not None and broker.normalize_capability(capability) is None:
                return _err(
                    "invalid_capability",
                    f"Unsupported capability {capability!r}. Expected one of: {', '.join(broker.CAPABILITIES)}.",
                    ctx=ctx,
                )

            limit = args.get("limit", 50)
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 200:
                return _err("invalid_args", "limit must be an integer between 1 and 200.", ctx=ctx)

            audit_limit = args.get("audit_limit", 20)
            if (
                isinstance(audit_limit, bool)
                or not isinstance(audit_limit, int)
                or audit_limit < 0
                or audit_limit > 100
            ):
                return _err("invalid_args", "audit_limit must be an integer between 0 and 100.", ctx=ctx)

            settings = get_settings(ctx)
            listing = broker.list_leases(
                active_only=active_only,
                capability=capability,
                limit=limit,
                audit_limit=audit_limit,
            )
            return _ok({"settings": settings, **listing})
        except Exception as exc:
            return _err("internal_error", f"lease_list failed: {exc}", ctx=ctx)

    return handle_lease_list


def make_lease_audit_owasp_handler(ctx_getter):
    def handle_lease_audit_owasp(args: dict[str, Any], **kwargs: Any) -> str:
        ctx = ctx_getter()
        try:
            if not isinstance(args, dict):
                return _err("invalid_args", "Arguments must be a JSON object.", ctx=ctx)

            raw_spec = args.get("spec")
            if raw_spec is None:
                raw_spec = args.get("spec_yaml")
            if raw_spec is None:
                raw_spec = args.get("spec_json")
            if raw_spec is None:
                return _err(
                    "invalid_args",
                    (
                        "Provide a declarative manifest via 'spec' (object), 'spec_json' (JSON string), "
                        "or 'spec_yaml' (Hermes plugin.yaml text)."
                    ),
                    ctx=ctx,
                )

            name = args.get("name")
            if name is not None:
                if not isinstance(name, str):
                    return _err("invalid_args", "name must be a string when provided.", ctx=ctx)
                if len(name) > MAX_MANIFEST_NAME_LEN:
                    return _err(
                        "invalid_args",
                        f"name exceeds maximum length of {MAX_MANIFEST_NAME_LEN} characters.",
                        ctx=ctx,
                    )

            try:
                report = broker.audit_owasp(raw_spec, name=name, ctx=ctx)
            except ValueError as exc:
                return _err("invalid_spec", str(exc), ctx=ctx)

            return _ok({"audit": report})
        except Exception as exc:
            return _err("internal_error", f"lease_audit_owasp failed: {exc}", ctx=ctx)

    return handle_lease_audit_owasp
