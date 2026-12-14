"""JSON schemas for the capability_leases Hermes toolset."""

from __future__ import annotations

from .broker import CAPABILITIES, MAX_TTL_S, MIN_TTL_S

_CAPABILITY_ENUM = list(CAPABILITIES)

LEASE_ISSUE_SCHEMA: dict = {
    "name": "lease_issue",
    "description": (
        "Issue a cryptographically signed (HMAC-SHA256) time-bounded capability lease "
        "(TTL 60-86400 s). Requires allow_agent_issue=true in plugin settings; otherwise "
        "returns operator_required with the exact /leases grant command for the human operator."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "capability": {
                "type": "string",
                "enum": _CAPABILITY_ENUM,
                "description": "Capability scope to lease.",
            },
            "ttl_s": {
                "type": "integer",
                "minimum": MIN_TTL_S,
                "maximum": MAX_TTL_S,
                "description": (
                    f"Time-to-live in seconds ({MIN_TTL_S}-{MAX_TTL_S}). "
                    "Omit to use the configured default_ttl_s."
                ),
            },
            "scope": {
                "type": "string",
                "description": (
                    "Glob scope constraining the lease (for example 'src/*', '*.github.com', "
                    "or '*'). Defaults to '*'."
                ),
            },
            "note": {
                "type": "string",
                "description": "Optional short justification stored in the lease ledger (redacted).",
            },
        },
        "required": ["capability"],
        "additionalProperties": False,
    },
}

LEASE_VERIFY_SCHEMA: dict = {
    "name": "lease_verify",
    "description": (
        "Verify a capability lease ID using constant-time HMAC-SHA256 verification, "
        "checking signature integrity, revocation, expiration, capability, and scope glob match."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "lease_id": {
                "type": "string",
                "description": "Lease identifier (for example 'lease_a1b2c3d4e5f60708').",
            },
            "capability": {
                "type": "string",
                "enum": _CAPABILITY_ENUM,
                "description": "Optional capability to verify against the lease.",
            },
            "target": {
                "type": "string",
                "description": "Optional file path, URL/host, command, or task to match against the lease scope glob.",
            },
        },
        "required": ["lease_id"],
        "additionalProperties": False,
    },
}

LEASE_REVOKE_SCHEMA: dict = {
    "name": "lease_revoke",
    "description": "Immediately revoke an active capability lease by lease_id.",
    "parameters": {
        "type": "object",
        "properties": {
            "lease_id": {
                "type": "string",
                "description": "Lease identifier to revoke immediately.",
            },
        },
        "required": ["lease_id"],
        "additionalProperties": False,
    },
}

LEASE_LIST_SCHEMA: dict = {
    "name": "lease_list",
    "description": (
        "List stored capability leases (with live HMAC integrity and TTL status) "
        "alongside a compact, redacted audit log summary."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "active_only": {
                "type": "boolean",
                "description": "If true (default), return only currently active valid leases.",
            },
            "capability": {
                "type": "string",
                "enum": _CAPABILITY_ENUM,
                "description": "Optional capability filter.",
            },
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": 200,
                "description": "Maximum number of leases to return (default 50).",
            },
            "audit_limit": {
                "type": "integer",
                "minimum": 0,
                "maximum": 100,
                "description": "Maximum number of recent audit log entries to return (default 20).",
            },
        },
        "additionalProperties": False,
    },
}

LEASE_AUDIT_OWASP_SCHEMA: dict = {
    "name": "lease_audit_owasp",
    "description": (
        "Run an offline OWASP LLM & Agentic security audit across 8 deterministic checks "
        "(LLM01, LLM02, LLM05, LLM06, LLM07, LLM08, SSRF/non-HTTPS, missing/wildcard scope bounds) "
        "on a declarative JSON plugin/MCP/agent spec or Hermes plugin.yaml manifest text."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "spec": {
                "type": "object",
                "description": (
                    "Declarative plugin/MCP/agent spec object containing keys such as "
                    "name, tools, permissions, endpoints, env, hooks, dependencies."
                ),
                "additionalProperties": True,
            },
            "spec_json": {
                "type": "string",
                "description": "Optional JSON-encoded string (or YAML text) alternative to spec.",
            },
            "spec_yaml": {
                "type": "string",
                "description": (
                    "Optional Hermes plugin.yaml (or declarative YAML manifest) text parsed "
                    "using a built-in stdlib YAML-subset parser."
                ),
            },
            "name": {
                "type": "string",
                "description": "Optional display name for the audited manifest.",
            },
        },
        "additionalProperties": False,
    },
}
