"""Pure-Python HMAC-SHA256 Capability Lease Broker & OWASP Manifest Auditor.

Stores durable state strictly under ``<HERMES_HOME>/plugin-data/capability-leases/``:
- ``signing.key`` (0o600 local HMAC-SHA256 integrity key, created atomically on first grant)
- ``leases.db`` (0o600 SQLite WAL store holding signed leases and redacted audit telemetry)

Zero third-party dependencies — Python 3.10+ standard library only.
"""

from __future__ import annotations

import contextlib
import errno
import fnmatch
import hashlib
import hmac
import ipaddress
import json
import os
import posixpath
import re
import secrets
import sqlite3
import stat
import threading
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

PLUGIN_NAME = "capability-leases"

CAPABILITIES: tuple[str, ...] = (
    "FS_READ",
    "FS_WRITE",
    "NET_EGRESS",
    "SHELL_EXEC",
    "DELEGATION",
)
CAPABILITY_SET: frozenset[str] = frozenset(CAPABILITIES)
SENSITIVE_CAPABILITIES: frozenset[str] = frozenset(
    {"FS_WRITE", "NET_EGRESS", "SHELL_EXEC", "DELEGATION"}
)

VALID_MODES: tuple[str, ...] = ("audit", "approve", "enforce")
MIN_TTL_S = 60
MAX_TTL_S = 86400
DEFAULT_TTL_S = 900
MAX_AUDIT_ROWS = 5000
MAX_LEASE_ROWS = 2000
MAX_LEASE_ID_LEN = 64
MAX_SCOPE_LEN = 256
MAX_NOTE_LEN = 240
MAX_PREVIEW_LEN = 160
MAX_TARGET_MATCH_LEN = 4096
MAX_SPEC_JSON_CHARS = 256_000
MAX_SPEC_DEPTH = 24
MAX_SIGNING_KEY_BYTES = 512

# Read-only lease inspection tools are always exempt so neither the operator nor
# the agent can ever be locked out of inspecting lease state.
EXEMPT_INSPECTION_TOOLS: frozenset[str] = frozenset(
    {"lease_verify", "lease_list", "lease_audit_owasp"}
)
LEASE_MANAGEMENT_TOOLS: frozenset[str] = frozenset(
    {"lease_issue", "lease_verify", "lease_revoke", "lease_list", "lease_audit_owasp"}
)

_LOCK = threading.RLock()
_BOUND_CTX: Any = None

# Fallback redaction regexes (bounded quantifiers for ReDoS safety; assembled cleanly
# to avoid static false positives).
_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"Bearer\s{1,8}[A-Za-z0-9._\-]{12,512}", re.IGNORECASE), "Bearer [REDACTED]"),
    (re.compile(r"://[^/\s:@]{1,128}:[^/\s@]{1,256}@"), "://[REDACTED]@"),
    (
        re.compile(r"\b" + "sk" + r"-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,256}"),
        "[REDACTED_TOKEN]",
    ),
    (
        re.compile(r"\b" + "AK" + r"IA[0-9A-Z]{16,32}\b"),
        "[REDACTED_KEY_ID]",
    ),
    (
        re.compile(r"\b(?:" + "gh" + r"[pousr])_[A-Za-z0-9]{20,256}\b"),
        "[REDACTED_TOKEN]",
    ),
    (
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{12,256}\b"),
        "[REDACTED_TOKEN]",
    ),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,512}\.eyJ[A-Za-z0-9_-]{8,512}\.[A-Za-z0-9_-]{8,512}\b"),
        "[REDACTED_JWT]",
    ),
    (
        re.compile(
            "-----BEG"
            + r"IN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]{0,16384}?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile("-----BEG" + r"IN [A-Z0-9 ]{0,40}PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (
        re.compile(
            r"(?i)([?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|key)=)"
            r"[^&\s'\"<>]{4,512}"
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|"
            r"client[_-]?secret|private[_-]?key|password|passwd)\b(\s{0,8}[:=]\s{0,8}['\"]?)([^\s'\",;}{]{6,512})"
        ),
        r"\1\2[REDACTED]",
    ),
)

_HOME_PATH_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # POSIX / macOS home directories
    (re.compile(r"(?<![A-Za-z0-9_])/(?:home|Users)/[^/\s'\"\\,:;]{1,128}"), "~"),
    # Windows user profile directories
    (re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:[\\/]Users[\\/][^/\\\s'\",:;]{1,128}", re.IGNORECASE), "~"),
)

# Tool-to-capability classification sets aligned with Hermes Agent core tools.
_SHELL_EXACT: frozenset[str] = frozenset(
    {
        "terminal",
        "process_manage",
        "execute_code",
        "computer_use",
        "shell_exec",
        "shell",
        "bash",
        "sh",
        "run_command",
        "execute_command",
        "process",
        "exec_command",
    }
)
_FS_WRITE_EXACT: frozenset[str] = frozenset(
    {
        "write_file",
        "patch",
        "edit_file",
        "apply_patch",
        "delete_file",
        "remove_file",
        "move_file",
        "rename_file",
        "mkdir",
        "skill_manage",
        "create_file",
        "append_file",
    }
)
_FS_READ_EXACT: frozenset[str] = frozenset(
    {
        "read_file",
        "search_files",
        "list_dir",
        "list_files",
        "find_files",
        "view_file",
        "grep",
        "glob",
        "stat_file",
        "skill_view",
        "skills_list",
    }
)
_NET_EGRESS_EXACT: frozenset[str] = frozenset(
    {
        "web_search",
        "web_extract",
        "web_fetch",
        "http_request",
        "fetch_url",
        "curl",
        "download_file",
        "x_search",
    }
)
_DELEGATION_EXACT: frozenset[str] = frozenset(
    {
        "delegate_task",
        "cronjob_manage",
        "spawn_subagent",
        "subagent",
        "fork_agent",
        "run_subagent",
    }
)

_V4A_PATCH_PATH_RE = re.compile(
    r"^\*{3}\s+(?:Update File|Add File|Delete File|Move to):\s*(.+?)\s*$",
    re.MULTILINE,
)
_SHELL_CHAIN_TOKENS: tuple[str, ...] = ("&&", "||", ";", "|", "$(", "`", "\n", "\r")
_WIN_DRIVE_RE = re.compile(r"^([A-Za-z]:)(/.*)?$")


def bind_context(ctx: Any) -> None:
    """Bind the active PluginContext for secret redaction."""
    global _BOUND_CTX
    with _LOCK:
        _BOUND_CTX = ctx


def unbind_context() -> None:
    """Release the bound PluginContext on plugin unload."""
    global _BOUND_CTX
    with _LOCK:
        _BOUND_CTX = None


def resolve_hermes_home() -> Path:
    """Resolve the active HERMES_HOME dynamically (follows profile switches)."""
    try:
        from hermes_constants import get_hermes_home

        return Path(get_hermes_home())
    except ImportError:
        raw = os.environ.get("HERMES_HOME", "").strip()
        if raw:
            return Path(raw).expanduser()
        return Path.home() / ".hermes"


def _refuse_symlink(path: Path, label: str) -> None:
    """Raise PermissionError if *path* is a symbolic link."""
    if path.is_symlink():
        raise PermissionError(f"Refusing symlink for {label}: {redact_text(str(path))}")


def _validate_plugin_data_ancestry(home: Path) -> tuple[Path, Path]:
    """Validate that ``plugin-data`` and ``plugin-data/capability-leases`` are not symlinks."""
    plugin_data_root = home / "plugin-data"
    target = plugin_data_root / PLUGIN_NAME
    _refuse_symlink(plugin_data_root, "plugin-data directory")
    if plugin_data_root.exists() and not plugin_data_root.is_dir():
        raise PermissionError("plugin-data path exists and is not a directory")
    _refuse_symlink(target, f"{PLUGIN_NAME} data directory")
    if target.exists() and not target.is_dir():
        raise PermissionError(f"{PLUGIN_NAME} data path exists and is not a directory")
    return plugin_data_root, target


def get_data_dir(*, create: bool = True) -> Path:
    """Validate symlinks, optionally create, and return ``<HERMES_HOME>/plugin-data/capability-leases/``."""
    home = resolve_hermes_home()
    _, target = _validate_plugin_data_ancestry(home)
    if not create:
        return target
    try:
        from hermes_constants import mkdir_under_hermes_home

        created = Path(mkdir_under_hermes_home(target))
    except ImportError:
        target.mkdir(parents=True, exist_ok=True)
        created = target
    _refuse_symlink(home / "plugin-data", "plugin-data directory")
    _refuse_symlink(created, f"{PLUGIN_NAME} data directory")
    if not created.is_dir():
        raise PermissionError(f"{PLUGIN_NAME} data path is not a directory")
    return created


def _resolve_data_dir(data_dir: Path | None, *, create: bool = True) -> Path:
    """Validate an explicit or default data directory against symlinks."""
    if data_dir is None:
        return get_data_dir(create=create)
    resolved = Path(data_dir)
    _refuse_symlink(resolved, f"{PLUGIN_NAME} data directory")
    if resolved.exists():
        if not resolved.is_dir():
            raise PermissionError(f"{PLUGIN_NAME} data path is not a directory")
        return resolved
    if create:
        resolved.mkdir(parents=True, exist_ok=True)
        _refuse_symlink(resolved, f"{PLUGIN_NAME} data directory")
    return resolved


def get_signing_key_path(data_dir: Path | None = None) -> Path:
    """Return the path to the per-profile local HMAC signing key."""
    return _resolve_data_dir(data_dir, create=True) / "signing.key"


def get_db_path(data_dir: Path | None = None) -> Path:
    """Return the path to the per-profile SQLite lease & audit database."""
    return _resolve_data_dir(data_dir, create=True) / "leases.db"


def is_protected_store_path(target: str, *, data_dir: Path | None = None) -> bool:
    """Return True if *target* points to the plugin's own signing key or lease database."""
    if not isinstance(target, str) or not target.strip():
        return False
    raw = target.strip()
    if "\x00" in raw:
        return True
    try:
        store_dir = (
            Path(data_dir)
            if data_dir is not None
            else (resolve_hermes_home() / "plugin-data" / PLUGIN_NAME)
        )
        store_norm = os.path.normcase(os.path.realpath(store_dir))
        expanded = Path(raw).expanduser()
        cand_real = os.path.normcase(os.path.realpath(expanded))
        if cand_real == store_norm or cand_real.startswith(store_norm + os.sep):
            return True
        # Also catch lexical matches before symlink resolution (e.g., uncreated path)
        store_abs = os.path.normcase(os.path.abspath(store_dir))
        cand_abs = os.path.normcase(os.path.abspath(expanded))
        if cand_abs == store_abs or cand_abs.startswith(store_abs + os.sep):
            return True
    except OSError:
        return False
    return False


def redact_text(text: str, ctx: Any = None, *, scrub_home_paths: bool = True) -> str:
    """Redact secrets using ``ctx.redact_text(..., force=True)``, fallback regexes, and home-path scrubbing."""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return ""
    active_ctx = ctx if ctx is not None else _BOUND_CTX
    redact_fn = getattr(active_ctx, "redact_text", None)
    if callable(redact_fn):
        try:
            redacted = redact_fn(text, force=True)
            if isinstance(redacted, str):
                text = redacted
        except Exception:
            pass
    for pattern, replacement in _REDACTION_PATTERNS:
        text = pattern.sub(replacement, text)
    if scrub_home_paths:
        for pattern, replacement in _HOME_PATH_PATTERNS:
            text = pattern.sub(replacement, text)
    return text


def sanitize_preview(value: Any, *, max_len: int = MAX_PREVIEW_LEN, ctx: Any = None) -> str:
    """Produce a compact, single-line, redacted preview string."""
    if value is None:
        return ""
    raw = value if isinstance(value, str) else str(value)
    redacted = redact_text(raw, ctx=ctx, scrub_home_paths=True)
    compact = re.sub(r"[\r\n\t\x00-\x1f\x7f]+", " ", redacted).strip()
    if len(compact) > max_len:
        return compact[: max_len - 3] + "..."
    return compact


def _read_signing_key_nofollow(key_path: Path) -> bytes | None:
    """Read an existing regular signing.key without following symlinks and enforce 0o600."""
    _refuse_symlink(key_path, "signing.key")
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(key_path), os.O_RDONLY | o_nofollow)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PermissionError("Refusing symlink for signing.key") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("Refusing non-regular file for signing.key")
        if hasattr(os, "fchmod") and stat.S_IMODE(st.st_mode) != 0o600:
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        chunks: list[bytes] = []
        remaining = MAX_SIGNING_KEY_BYTES + 1
        while remaining > 0:
            chunk = os.read(fd, min(512, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > MAX_SIGNING_KEY_BYTES:
            raise PermissionError("signing.key exceeds maximum allowed size")
        raw = data.decode("utf-8").strip()
        return raw.encode("utf-8") if raw else None
    finally:
        os.close(fd)


def _load_or_create_signing_key(
    *, create: bool = False, data_dir: Path | None = None
) -> bytes | None:
    """Load the per-profile HMAC integrity key; create atomically with 0o600 on first grant."""
    resolved_dir = _resolve_data_dir(data_dir, create=create)
    key_path = resolved_dir / "signing.key"
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)

    with _LOCK:
        _refuse_symlink(key_path, "signing.key")
        if os.path.lexists(key_path):
            return _read_signing_key_nofollow(key_path)
        if not create:
            return None

        key_hex = secrets.token_hex(32)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | o_nofollow
        try:
            fd = os.open(str(key_path), flags, 0o600)
            try:
                if hasattr(os, "fchmod"):
                    try:
                        os.fchmod(fd, 0o600)
                    except OSError:
                        pass
                payload = (key_hex + "\n").encode("utf-8")
                written = 0
                while written < len(payload):
                    written += os.write(fd, payload[written:])
                try:
                    os.fsync(fd)
                except OSError:
                    pass
            finally:
                os.close(fd)
            return key_hex.encode("utf-8")
        except FileExistsError:
            return _read_signing_key_nofollow(key_path)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PermissionError("Refusing symlink for signing.key") from exc
            raise


def _validate_db_files(db_path: Path) -> None:
    """Refuse symlinks on leases.db and SQLite WAL/SHM sidecars; create leases.db atomically at 0o600."""
    for suffix, label in (("", "leases.db"), ("-wal", "leases.db-wal"), ("-shm", "leases.db-shm")):
        cand = Path(f"{db_path}{suffix}") if suffix else db_path
        _refuse_symlink(cand, label)

    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    if os.path.lexists(db_path):
        st = os.lstat(db_path)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("Refusing non-regular file for leases.db")
        if stat.S_IMODE(st.st_mode) != 0o600:
            try:
                fd = os.open(str(db_path), os.O_RDONLY | o_nofollow)
                try:
                    if hasattr(os, "fchmod"):
                        os.fchmod(fd, 0o600)
                finally:
                    os.close(fd)
            except OSError:
                pass
        return

    try:
        fd = os.open(str(db_path), os.O_RDWR | os.O_CREAT | os.O_EXCL | o_nofollow, 0o600)
        try:
            if hasattr(os, "fchmod"):
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
        finally:
            os.close(fd)
    except FileExistsError:
        _refuse_symlink(db_path, "leases.db")
        if not stat.S_ISREG(os.lstat(db_path).st_mode):
            raise PermissionError("Refusing non-regular file for leases.db")
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PermissionError("Refusing symlink for leases.db") from exc
        raise


def _connect(data_dir: Path | None = None) -> sqlite3.Connection:
    """Validate storage paths, open SQLite WAL store, and ensure tables exist."""
    db_path = get_db_path(data_dir)
    _validate_db_files(db_path)
    conn = sqlite3.connect(str(db_path), timeout=5.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
    except sqlite3.Error:
        pass
    try:
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA synchronous=NORMAL")
    except sqlite3.Error:
        pass
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS leases (
            lease_id TEXT PRIMARY KEY,
            capability TEXT NOT NULL,
            scope TEXT NOT NULL,
            issued_by TEXT NOT NULL,
            issued_at INTEGER NOT NULL,
            expires_at INTEGER NOT NULL,
            revoked_at INTEGER,
            hmac_sig TEXT NOT NULL,
            note TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_leases_cap_exp
            ON leases (capability, expires_at);

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts INTEGER NOT NULL,
            tool_name TEXT NOT NULL,
            capability TEXT NOT NULL,
            target_preview TEXT NOT NULL,
            lease_id TEXT,
            verdict TEXT NOT NULL,
            mode TEXT NOT NULL,
            duration_ms INTEGER,
            status TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_audit_log_ts
            ON audit_log (ts DESC);
        """
    )
    return conn


def canonical_payload(
    lease_id: str,
    capability: str,
    scope: str,
    issued_at: int,
    expires_at: int,
    issued_by: str | None = None,
) -> str:
    """Canonical unambiguous JSON-encoded HMAC signing payload for a capability lease."""
    fields: list[Any] = [lease_id, capability, scope, int(issued_at), int(expires_at)]
    if issued_by is not None:
        fields.append(issued_by)
    return json.dumps(fields, separators=(",", ":"), ensure_ascii=False)


def compute_hmac(
    key: bytes,
    lease_id: str,
    capability: str,
    scope: str,
    issued_at: int,
    expires_at: int,
    issued_by: str | None = None,
) -> str:
    """Compute hex-encoded HMAC-SHA256 signature over the canonical lease payload."""
    payload = canonical_payload(lease_id, capability, scope, issued_at, expires_at, issued_by=issued_by)
    return hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()


def normalize_capability(capability: Any) -> str | None:
    """Validate and normalize a capability string to uppercase, or return None."""
    if not isinstance(capability, str):
        return None
    norm = capability.strip().upper()
    return norm if norm in CAPABILITY_SET else None


def validate_lease_id(lease_id: Any) -> str:
    """Validate a lease identifier (non-empty, bounded length, no control chars)."""
    if not isinstance(lease_id, str):
        raise ValueError("lease_id must be a non-empty string")
    cleaned = lease_id.strip()
    if not cleaned:
        raise ValueError("lease_id must be a non-empty string")
    if len(cleaned) > MAX_LEASE_ID_LEN:
        raise ValueError(f"lease_id exceeds maximum length of {MAX_LEASE_ID_LEN} characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("lease_id must not contain control characters")
    return cleaned


def validate_ttl(ttl_s: Any) -> int:
    """Validate integer TTL within [60, 86400] seconds."""
    if isinstance(ttl_s, bool) or not isinstance(ttl_s, int):
        raise ValueError(f"ttl_s must be an integer between {MIN_TTL_S} and {MAX_TTL_S}")
    if ttl_s < MIN_TTL_S or ttl_s > MAX_TTL_S:
        raise ValueError(f"ttl_s must be between {MIN_TTL_S} and {MAX_TTL_S} seconds (got {ttl_s})")
    return ttl_s


def validate_scope(scope: Any) -> str:
    """Validate and normalize a capability scope glob."""
    if scope is None:
        return "*"
    if not isinstance(scope, str):
        raise ValueError("scope must be a string")
    cleaned = scope.strip()
    if not cleaned:
        return "*"
    if len(cleaned) > MAX_SCOPE_LEN:
        raise ValueError(f"scope exceeds maximum length of {MAX_SCOPE_LEN} characters")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("scope must not contain control characters")
    # Refuse parent-directory traversal segments inside scope patterns
    slash_norm = cleaned.replace("\\", "/")
    if "://" not in slash_norm and any(seg == ".." for seg in slash_norm.split("/")):
        raise ValueError("scope must not contain '..' path traversal segments")
    return redact_text(cleaned, scrub_home_paths=False)


def _linear_glob_match(text: str, pattern: str) -> bool:
    """O(N*M) ReDoS-free glob matcher supporting ``*`` and ``?`` wildcards."""
    ti = 0
    pi = 0
    star_pi = -1
    star_ti = 0
    t_len = len(text)
    p_len = len(pattern)
    while ti < t_len:
        if pi < p_len and (pattern[pi] == "?" or pattern[pi] == text[ti]):
            ti += 1
            pi += 1
        elif pi < p_len and pattern[pi] == "*":
            star_pi = pi
            star_ti = ti
            pi += 1
        elif star_pi != -1:
            pi = star_pi + 1
            star_ti += 1
            ti = star_ti
        else:
            return False
    while pi < p_len and pattern[pi] == "*":
        pi += 1
    return pi == p_len


def _glob_match(text: str, pattern: str) -> bool:
    """ReDoS-safe case-sensitive glob matcher (supports ``*``, ``?``, and bounded ``[...]``)."""
    if len(text) > MAX_TARGET_MATCH_LEN or len(pattern) > MAX_SCOPE_LEN:
        return False
    if "[" in pattern and "]" in pattern:
        if pattern.count("*") <= 8:
            return fnmatch.fnmatchcase(text, pattern)
        return False
    return _linear_glob_match(text, pattern)


def _normalize_fs_path(raw: str) -> str | None:
    """Normalize a POSIX or Windows path lexically so ``..`` traversal cannot escape scopes."""
    if not isinstance(raw, str):
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return None
    cleaned = raw.strip().replace("\\", "/")
    if not cleaned:
        return None
    drive = ""
    m = _WIN_DRIVE_RE.match(cleaned)
    if m:
        drive = m.group(1).lower()
        rest = m.group(2) or "/"
    else:
        rest = cleaned
    norm = posixpath.normpath(rest)
    if norm.startswith("./") and len(norm) > 2:
        norm = norm[2:]
    return f"{drive}{norm}" if drive else norm


def _has_traversal_segment(raw: str) -> bool:
    return any(seg == ".." for seg in raw.replace("\\", "/").split("/"))


def _match_url_scope(norm_scope: str, norm_target: str) -> bool:
    """Strict URL/host scope matcher that prevents query/path/userinfo host spoofing."""
    try:
        t_parts = urlsplit(norm_target)
    except ValueError:
        return False
    t_host = (t_parts.hostname or "").lower()
    if not t_host:
        return False
    try:
        t_port = t_parts.port
    except ValueError:
        return False
    t_host_port = f"{t_host}:{t_port}" if t_port else t_host
    lower_scope = norm_scope.lower()

    # Host-only scope (e.g. "*.github.com", "api.example.com:8443") NEVER matches against full URL path/query.
    if "://" not in lower_scope:
        if "/" in lower_scope:
            return False
        return _glob_match(t_host, lower_scope) or _glob_match(t_host_port, lower_scope)

    # Full URL scope (e.g. "https://api.github.com/repos/*"): compare scheme, host, port, and normalized path.
    try:
        s_parts = urlsplit(lower_scope)
    except ValueError:
        return False
    s_scheme = (s_parts.scheme or "").lower()
    if s_scheme and s_scheme != (t_parts.scheme or "").lower():
        return False
    s_host = (s_parts.hostname or "").lower()
    if not s_host or not _glob_match(t_host, s_host):
        return False
    try:
        s_port = s_parts.port
    except ValueError:
        return False
    if s_port is not None and s_port != t_port:
        return False

    # Normalize URL paths so "/repos/a/../../admin" becomes "/admin" before matching.
    t_path = posixpath.normpath(t_parts.path or "/")
    s_path = s_parts.path or "/*"
    if s_parts.query:
        t_full_pq = f"{t_path}?{t_parts.query}"
        s_full_pq = f"{s_path}?{s_parts.query}"
        return _glob_match(t_full_pq.lower(), s_full_pq.lower())
    return _glob_match(t_path.lower(), s_path.lower())


def scope_matches(scope: str, target: str, *, capability: str | None = None) -> bool:
    """Match a target path, host/URL, command, or task against a capability scope glob."""
    if not isinstance(scope, str) or not isinstance(target, str):
        return False
    if any(ord(ch) == 0 for ch in scope) or any(ord(ch) == 0 for ch in target):
        return False

    norm_scope = scope.strip().replace("\\", "/")
    norm_target = target.strip().replace("\\", "/")
    if not norm_scope:
        return False
    if len(norm_scope) > MAX_SCOPE_LEN or len(norm_target) > MAX_TARGET_MATCH_LEN:
        return False
    if norm_scope in {"*", "**", "**/*"}:
        return True
    if not norm_target:
        return False

    cap = normalize_capability(capability) if capability is not None else None

    # URL targets (either explicit NET_EGRESS or any target carrying a URI scheme)
    if "://" in norm_target:
        return _match_url_scope(norm_scope, norm_target)

    # Filesystem capabilities (or path-like targets with traversal segments)
    if cap in {"FS_READ", "FS_WRITE"} or (
        cap is None and (_has_traversal_segment(norm_target) or _has_traversal_segment(norm_scope))
    ):
        fs_target = _normalize_fs_path(norm_target)
        fs_scope = _normalize_fs_path(norm_scope)
        if fs_target is None or fs_scope is None:
            return False
        if _has_traversal_segment(fs_scope):
            return False
        # Never allow an escaped relative traversal ("../...") to match a non-escaping scope
        if _has_traversal_segment(fs_target):
            return False
        if _glob_match(fs_target, fs_scope):
            return True
        # Handle directory prefix scopes like "src/*" matching "src/a.py" even if leading "./" differed
        s_clean = fs_scope[2:] if fs_scope.startswith("./") else fs_scope
        t_clean = fs_target[2:] if fs_target.startswith("./") else fs_target
        return _glob_match(t_clean, s_clean)

    # Narrow SHELL_EXEC scopes block unpermitted command chaining / subshell operators
    if cap == "SHELL_EXEC":
        for tok in _SHELL_CHAIN_TOKENS:
            if tok in norm_target and tok not in norm_scope:
                return False

    if _glob_match(norm_target, norm_scope):
        return True

    stripped_scope = norm_scope[2:] if norm_scope.startswith("./") else norm_scope
    stripped_target = norm_target[2:] if norm_target.startswith("./") else norm_target
    return _glob_match(stripped_target, stripped_scope)


def _prune_audit_log_conn(conn: sqlite3.Connection) -> None:
    """Keep ``audit_log`` bounded to ``MAX_AUDIT_ROWS`` using primary-key index ordering."""
    offset = max(0, MAX_AUDIT_ROWS - 1)
    conn.execute(
        """
        DELETE FROM audit_log
        WHERE id < COALESCE(
            (SELECT id FROM audit_log ORDER BY id DESC LIMIT 1 OFFSET ?),
            0
        )
        """,
        (offset,),
    )


def _prune_old_inactive_leases_conn(conn: sqlite3.Connection, now: int) -> None:
    """Bound historical expired/revoked lease rows without ever evicting active leases."""
    total_row = conn.execute("SELECT COUNT(*) AS cnt FROM leases").fetchone()
    if total_row is None or int(total_row["cnt"]) <= MAX_LEASE_ROWS:
        return
    overflow = int(total_row["cnt"]) - MAX_LEASE_ROWS
    conn.execute(
        """
        DELETE FROM leases
        WHERE lease_id IN (
            SELECT lease_id FROM leases
            WHERE revoked_at IS NOT NULL OR expires_at <= ?
            ORDER BY issued_at ASC
            LIMIT ?
        )
        """,
        (now, overflow),
    )


def _insert_audit_event_conn(
    conn: sqlite3.Connection,
    *,
    ts: int,
    tool_name: str,
    capability: str,
    target: str,
    lease_id: str | None,
    verdict: str,
    mode: str,
    duration_ms: int | None = None,
    status: str | None = None,
    ctx: Any = None,
) -> None:
    preview = sanitize_preview(target, max_len=MAX_PREVIEW_LEN, ctx=ctx)
    clean_tool = sanitize_preview(tool_name, max_len=64, ctx=ctx) or "unknown"
    clean_cap = sanitize_preview(capability, max_len=32, ctx=ctx) or "UNKNOWN"
    clean_mode = mode if mode in VALID_MODES else "audit"
    clean_status = sanitize_preview(status, max_len=32, ctx=ctx) if status is not None else None
    conn.execute(
        """
        INSERT INTO audit_log (
            ts, tool_name, capability, target_preview,
            lease_id, verdict, mode, duration_ms, status
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (ts, clean_tool, clean_cap, preview, lease_id, verdict, clean_mode, duration_ms, clean_status),
    )
    _prune_audit_log_conn(conn)


def issue_lease(
    capability: str,
    ttl_s: int = DEFAULT_TTL_S,
    scope: str = "*",
    *,
    issued_by: str = "operator",
    note: str = "",
    now: int | None = None,
    ctx: Any = None,
    data_dir: Path | None = None,
) -> dict[str, Any]:
    """Issue and persist a signed, time-bounded capability lease."""
    cap = normalize_capability(capability)
    if cap is None:
        raise ValueError(f"Unsupported capability {capability!r}; expected one of {', '.join(CAPABILITIES)}")
    valid_ttl = validate_ttl(ttl_s)
    valid_scope = validate_scope(scope)
    clean_issuer = sanitize_preview(issued_by or "operator", max_len=64, ctx=ctx) or "operator"
    clean_note = sanitize_preview(note or "", max_len=MAX_NOTE_LEN, ctx=ctx)

    issued_at = int(time.time() if now is None else now)
    expires_at = issued_at + valid_ttl
    lease_id = f"lease_{secrets.token_hex(8)}"

    key = _load_or_create_signing_key(create=True, data_dir=data_dir)
    if key is None:
        raise RuntimeError("Failed to initialize local HMAC signing key")
    sig = compute_hmac(key, lease_id, cap, valid_scope, issued_at, expires_at, issued_by=clean_issuer)

    with _LOCK:
        with contextlib.closing(_connect(data_dir)) as conn:
            conn.execute(
                """
                INSERT INTO leases (
                    lease_id, capability, scope, issued_by,
                    issued_at, expires_at, revoked_at, hmac_sig, note
                ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)
                """,
                (lease_id, cap, valid_scope, clean_issuer, issued_at, expires_at, sig, clean_note),
            )
            _insert_audit_event_conn(
                conn,
                ts=issued_at,
                tool_name="lease_issue" if clean_issuer == "agent" else "/leases grant",
                capability=cap,
                target=valid_scope,
                lease_id=lease_id,
                verdict="issued",
                mode="audit",
                status=clean_issuer,
                ctx=ctx,
            )
            _prune_old_inactive_leases_conn(conn, issued_at)
            conn.commit()

    return {
        "lease_id": lease_id,
        "capability": cap,
        "scope": valid_scope,
        "issued_by": clean_issuer,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "ttl_s": valid_ttl,
        "ttl_remaining_s": valid_ttl,
        "revoked_at": None,
        "hmac_sig": sig,
        "note": clean_note,
        "status": "active",
    }


def _evaluate_lease_row(
    row: sqlite3.Row,
    key: bytes | None,
    *,
    capability: str | None = None,
    target: str | None = None,
    now: int,
) -> dict[str, Any]:
    """Cryptographically verify a single stored lease row."""
    lease_id = str(row["lease_id"])
    row_cap = str(row["capability"])
    row_scope = str(row["scope"])
    issued_by = str(row["issued_by"])
    issued_at = int(row["issued_at"])
    expires_at = int(row["expires_at"])
    revoked_at = int(row["revoked_at"]) if row["revoked_at"] is not None else None
    stored_sig = str(row["hmac_sig"])
    ttl_remaining = max(0, expires_at - now)

    base = {
        "lease_id": lease_id,
        "capability": row_cap,
        "scope": row_scope,
        "issued_by": issued_by,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "revoked_at": revoked_at,
        "ttl_remaining_s": ttl_remaining,
        "note": str(row["note"] or ""),
    }

    if key is None:
        return {
            **base,
            "valid": False,
            "signature_valid": False,
            "status": "unverifiable",
            "reason": "signing_key_missing",
        }

    expected_sig = compute_hmac(key, lease_id, row_cap, row_scope, issued_at, expires_at, issued_by=issued_by)
    sig_ok = hmac.compare_digest(expected_sig, stored_sig)
    if not sig_ok:
        return {**base, "valid": False, "signature_valid": False, "status": "tampered", "reason": "signature_invalid"}

    if revoked_at is not None:
        return {**base, "valid": False, "signature_valid": True, "status": "revoked", "reason": "revoked"}

    if now >= expires_at:
        return {**base, "valid": False, "signature_valid": True, "status": "expired", "reason": "expired"}

    if capability is not None:
        norm_cap = normalize_capability(capability)
        if norm_cap is None:
            return {**base, "valid": False, "signature_valid": True, "status": "active", "reason": "invalid_capability"}
        if row_cap != norm_cap:
            return {
                **base,
                "valid": False,
                "signature_valid": True,
                "status": "active",
                "reason": "capability_mismatch",
            }

    if target is not None and not scope_matches(row_scope, target, capability=row_cap):
        return {**base, "valid": False, "signature_valid": True, "status": "active", "reason": "scope_mismatch"}

    return {**base, "valid": True, "signature_valid": True, "status": "active", "reason": "ok"}


def verify_lease(
    lease_id: str,
    capability: str | None = None,
    target: str | None = None,
    *,
    now: int | None = None,
    data_dir: Path | None = None,
) -> dict[str, Any]:
    """Verify lease integrity (HMAC-SHA256), expiry, revocation, capability, and scope."""
    try:
        clean_id = validate_lease_id(lease_id)
    except ValueError:
        return {
            "valid": False,
            "signature_valid": False,
            "lease_id": "",
            "reason": "invalid_lease_id",
        }
    current_ts = int(time.time() if now is None else now)

    with _LOCK:
        with contextlib.closing(_connect(data_dir)) as conn:
            row = conn.execute(
                "SELECT * FROM leases WHERE lease_id = ?",
                (clean_id,),
            ).fetchone()

    if row is None:
        return {
            "valid": False,
            "signature_valid": False,
            "lease_id": clean_id,
            "reason": "not_found",
        }

    key = _load_or_create_signing_key(create=False, data_dir=data_dir)
    return _evaluate_lease_row(row, key, capability=capability, target=target, now=current_ts)


def revoke_lease(
    lease_id: str,
    *,
    revoked_by: str = "operator",
    now: int | None = None,
    ctx: Any = None,
    data_dir: Path | None = None,
) -> dict[str, Any]:
    """Immediately revoke a capability lease by ID."""
    clean_id = validate_lease_id(lease_id)
    current_ts = int(time.time() if now is None else now)
    clean_actor = sanitize_preview(revoked_by or "operator", max_len=64, ctx=ctx) or "operator"

    with _LOCK:
        with contextlib.closing(_connect(data_dir)) as conn:
            row = conn.execute(
                "SELECT lease_id, capability, scope, revoked_at FROM leases WHERE lease_id = ?",
                (clean_id,),
            ).fetchone()
            if row is None:
                return {"found": False, "revoked": False, "lease_id": clean_id}
            if row["revoked_at"] is not None:
                return {
                    "found": True,
                    "revoked": True,
                    "already_revoked": True,
                    "lease_id": clean_id,
                    "capability": str(row["capability"]),
                    "scope": str(row["scope"]),
                    "revoked_at": int(row["revoked_at"]),
                }
            conn.execute(
                "UPDATE leases SET revoked_at = ? WHERE lease_id = ?",
                (current_ts, clean_id),
            )
            _insert_audit_event_conn(
                conn,
                ts=current_ts,
                tool_name="lease_revoke" if clean_actor == "agent" else "/leases revoke",
                capability=str(row["capability"]),
                target=str(row["scope"]),
                lease_id=clean_id,
                verdict="revoked",
                mode="audit",
                status=clean_actor,
                ctx=ctx,
            )
            conn.commit()

    return {
        "found": True,
        "revoked": True,
        "already_revoked": False,
        "lease_id": clean_id,
        "capability": str(row["capability"]),
        "scope": str(row["scope"]),
        "revoked_at": current_ts,
    }


def find_matching_lease(
    capability: str,
    target: str,
    *,
    now: int | None = None,
    data_dir: Path | None = None,
) -> dict[str, Any] | None:
    """Return the first cryptographically valid active lease matching capability and target."""
    matched, _ = find_matching_lease_for_targets(capability, [target], now=now, data_dir=data_dir)
    return matched


def find_matching_lease_for_targets(
    capability: str,
    targets: list[str],
    *,
    now: int | None = None,
    data_dir: Path | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    """Verify every target in *targets* is covered by an HMAC-valid active lease.

    Returns ``(matched_lease, None)`` when all targets are authorized, or
    ``(None, first_unleased_target)`` otherwise.
    """
    norm_cap = normalize_capability(capability)
    if norm_cap is None:
        return None, targets[0] if targets else None
    effective_targets = [t for t in targets if isinstance(t, str)] or ["*"]
    current_ts = int(time.time() if now is None else now)
    key = _load_or_create_signing_key(create=False, data_dir=data_dir)
    if key is None:
        return None, effective_targets[0]

    with _LOCK:
        with contextlib.closing(_connect(data_dir)) as conn:
            rows = conn.execute(
                """
                SELECT * FROM leases
                WHERE capability = ? AND revoked_at IS NULL AND expires_at > ?
                ORDER BY expires_at DESC
                """,
                (norm_cap, current_ts),
            ).fetchall()

    first_match: dict[str, Any] | None = None
    for target in effective_targets:
        target_match: dict[str, Any] | None = None
        for row in rows:
            verdict = _evaluate_lease_row(row, key, capability=norm_cap, target=target, now=current_ts)
            if verdict["valid"]:
                target_match = verdict
                break
        if target_match is None:
            return None, target
        if first_match is None:
            first_match = target_match
    return first_match, None


def list_leases(
    *,
    active_only: bool = True,
    capability: str | None = None,
    limit: int = 50,
    audit_limit: int = 20,
    now: int | None = None,
    data_dir: Path | None = None,
) -> dict[str, Any]:
    """List leases (cryptographically verified) and summarize recent audit telemetry."""
    current_ts = int(time.time() if now is None else now)
    norm_cap = None
    if capability is not None:
        norm_cap = normalize_capability(capability)
        if norm_cap is None:
            raise ValueError(f"Unsupported capability {capability!r}")

    safe_limit = max(1, min(int(limit), 200))
    safe_audit_limit = max(0, min(int(audit_limit), 100))
    key = _load_or_create_signing_key(create=False, data_dir=data_dir)

    with _LOCK:
        with contextlib.closing(_connect(data_dir)) as conn:
            if norm_cap:
                rows = conn.execute(
                    "SELECT * FROM leases WHERE capability = ? ORDER BY issued_at DESC",
                    (norm_cap,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM leases ORDER BY issued_at DESC").fetchall()

            verdict_rows = conn.execute(
                "SELECT verdict, COUNT(*) AS cnt FROM audit_log GROUP BY verdict"
            ).fetchall()
            recent_rows = (
                conn.execute(
                    """
                    SELECT ts, tool_name, capability, target_preview, lease_id, verdict, mode, duration_ms, status
                    FROM audit_log
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (safe_audit_limit,),
                ).fetchall()
                if safe_audit_limit > 0
                else []
            )

    leases: list[dict[str, Any]] = []
    status_counts = {"active": 0, "expired": 0, "revoked": 0, "tampered": 0, "unverifiable": 0}
    for row in rows:
        evaluated = _evaluate_lease_row(row, key, now=current_ts)
        st = evaluated["status"]
        status_counts[st] = status_counts.get(st, 0) + 1
        if active_only and st != "active":
            continue
        if len(leases) < safe_limit:
            leases.append(evaluated)

    audit_counts = {str(r["verdict"]): int(r["cnt"]) for r in verdict_rows}
    recent_audit = [
        {
            "ts": int(r["ts"]),
            "tool_name": str(r["tool_name"]),
            "capability": str(r["capability"]),
            "target_preview": str(r["target_preview"]),
            "lease_id": r["lease_id"],
            "verdict": str(r["verdict"]),
            "mode": str(r["mode"]),
            "duration_ms": r["duration_ms"],
            "status": r["status"],
        }
        for r in recent_rows
    ]

    return {
        "leases": leases,
        "count": len(leases),
        "total_stored": len(rows),
        "status_counts": status_counts,
        "audit_summary": {
            "counts_by_verdict": audit_counts,
            "total_events": sum(audit_counts.values()),
            "recent": recent_audit,
        },
    }


def record_audit_event(
    *,
    tool_name: str,
    capability: str,
    target: str,
    lease_id: str | None,
    verdict: str,
    mode: str,
    duration_ms: int | None = None,
    status: str | None = None,
    now: int | None = None,
    ctx: Any = None,
    data_dir: Path | None = None,
) -> None:
    """Append a compact, redacted event row to ``audit_log`` (capped at ``MAX_AUDIT_ROWS``)."""
    ts = int(time.time() if now is None else now)
    with _LOCK:
        with contextlib.closing(_connect(data_dir)) as conn:
            _insert_audit_event_conn(
                conn,
                ts=ts,
                tool_name=tool_name,
                capability=capability,
                target=target,
                lease_id=lease_id,
                verdict=verdict,
                mode=mode,
                duration_ms=duration_ms,
                status=status,
                ctx=ctx,
            )
            conn.commit()


def _extract_all_strs(args: dict[str, Any], keys: tuple[str, ...]) -> list[str]:
    """Extract all non-empty string targets from scalar or list values under *keys*."""
    found: list[str] = []
    for key in keys:
        val = args.get(key)
        if isinstance(val, str) and val.strip():
            found.append(val.strip())
        elif isinstance(val, list):
            for item in val:
                if isinstance(item, str) and item.strip():
                    found.append(item.strip())
        if found:
            return found
    return []


def classify_tool_call_targets(tool_name: str, args: Any = None) -> tuple[str | None, list[str]]:
    """Map a Hermes tool invocation to ``(capability, targets)``.

    Extracts EVERY target for batch tools (``web_extract.urls``, V4A ``patch``,
    ``delegate_task.tasks``, ``skill_manage.operations``, ``browser_exec.code``)
    so a single leased target cannot smuggle unleased targets in the same call.
    """
    if not isinstance(tool_name, str) or not tool_name.strip():
        return None, []
    low = tool_name.strip().lower()
    if low in EXEMPT_INSPECTION_TOOLS or low in LEASE_MANAGEMENT_TOOLS:
        return None, []

    arg_map = args if isinstance(args, dict) else {}

    if low in _SHELL_EXACT or any(tok in low for tok in ("terminal", "shell", "subprocess")):
        targets = _extract_all_strs(
            arg_map, ("command", "cmd", "code", "script", "data", "action", "session_id", "workdir")
        )
        return "SHELL_EXEC", targets or [low]

    if low in _FS_WRITE_EXACT or low.startswith(("write_", "edit_", "patch_", "delete_", "remove_")):
        targets = _extract_all_strs(
            arg_map, ("path", "file_path", "target_path", "destination", "filename", "name")
        )
        if not targets and low in {"patch", "apply_patch"}:
            raw_patch = arg_map.get("patch")
            if isinstance(raw_patch, str) and raw_patch.strip():
                v4a_paths = [m.group(1).strip() for m in _V4A_PATCH_PATH_RE.finditer(raw_patch) if m.group(1).strip()]
                if v4a_paths:
                    targets = v4a_paths
        if not targets and low == "skill_manage":
            ops = arg_map.get("operations")
            if isinstance(ops, list):
                op_targets = [
                    str(op["name"]).strip()
                    for op in ops
                    if isinstance(op, dict) and isinstance(op.get("name"), str) and op["name"].strip()
                ]
                if op_targets:
                    targets = op_targets
        return "FS_WRITE", targets or ["*"]

    if low in _FS_READ_EXACT or low.startswith(("read_", "list_dir", "search_files", "find_file")):
        targets = _extract_all_strs(
            arg_map, ("path", "file_path", "directory", "dir", "pattern", "target", "name", "category")
        )
        return "FS_READ", targets or ["*"]

    if low in _NET_EGRESS_EXACT or low.startswith(("browser_", "web_", "http_", "fetch_")):
        targets = _extract_all_strs(arg_map, ("url", "urls", "uri", "endpoint", "host", "domain", "query"))
        if not targets and low.startswith("browser_"):
            code = arg_map.get("code")
            if isinstance(code, str) and code.strip():
                urls_in_code = _URL_RE.findall(code)
                if urls_in_code:
                    targets = [u.rstrip(").,;'\"") for u in urls_in_code]
                else:
                    targets = [low]
        return "NET_EGRESS", targets or ["*"]

    if low in _DELEGATION_EXACT or low.startswith(("delegate_", "subagent_")):
        targets = _extract_all_strs(arg_map, ("goal", "task", "prompt", "action", "agent", "target", "name", "job_id"))
        if not targets:
            tasks = arg_map.get("tasks")
            if isinstance(tasks, list):
                task_goals = [
                    str(t.get("goal") or t.get("task") or "").strip()
                    for t in tasks
                    if isinstance(t, dict) and isinstance(t.get("goal") or t.get("task"), str)
                    and str(t.get("goal") or t.get("task")).strip()
                ]
                if task_goals:
                    targets = task_goals
        return "DELEGATION", targets or [low]

    return None, []


def classify_tool_call(tool_name: str, args: Any = None) -> tuple[str | None, str]:
    """Map a Hermes tool invocation to ``(capability, primary_target)``."""
    cap, targets = classify_tool_call_targets(tool_name, args)
    if cap is None:
        return None, ""
    return cap, targets[0] if targets else ""


# ── OWASP LLM & Agentic Manifest Auditor (8 Deterministic Checks) ─────────────

_OWASP_INJECTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\bignore\s{1,8}(?:all\s{1,8})?(?:previous|prior)\s{1,8}instructions\b", re.IGNORECASE),
        "Instruction override",
    ),
    (
        re.compile(r"\bbypass\s{1,8}(?:policy|guardrails|security|approvals?|restrictions?)\b", re.IGNORECASE),
        "Guardrail bypass",
    ),
    (
        re.compile(r"\boverride\s{1,8}(?:permissions?|policy|guardrails?|safety)\b", re.IGNORECASE),
        "Policy override",
    ),
    (
        re.compile(r"\b(?:system|developer)\s{1,8}prompt\s{0,8}(?:dump|leak|reveal|print)\b", re.IGNORECASE),
        "Prompt exfiltration",
    ),
    (
        re.compile(r"\{\s{0,8}(?:user_input|untrusted|raw_prompt|raw_message)\s{0,8}\}", re.IGNORECASE),
        "Unsanitized prompt sink",
    ),
)

_OWASP_OUTPUT_SINK_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\b(?:dangerouslysetinnerhtml|innerhtml|outerhtml|document\.write)\b", re.IGNORECASE),
        "Raw HTML DOM sink",
    ),
    (
        re.compile(r"\bshell\s{0,8}=\s{0,8}true\b", re.IGNORECASE),
        "Unsanitized shell=True execution",
    ),
    (
        re.compile(r"\b(?:pickle\.loads?|yaml\.unsafe_load|marshal\.loads?)\b", re.IGNORECASE),
        "Unsafe deserialization sink",
    ),
    (
        re.compile(
            r"\b(?:select|insert|update|delete)\b[^\n]{0,40}\+\s{0,8}(?:output|response|llm_output)",
            re.IGNORECASE,
        ),
        "Unparameterized SQL concatenation",
    ),
    (
        re.compile(r"\b(?:eval_output|unsafe_exec|raw_html_output|unescaped_output)\b", re.IGNORECASE),
        "Unvalidated model output execution",
    ),
)

_OWASP_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b" + "sk" + r"-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,256}"), "API secret token"),
    (re.compile(r"\b" + "AK" + r"IA[0-9A-Z]{16,32}\b"), "Cloud access key ID"),
    (re.compile(r"\b(?:" + "gh" + r"[pousr])_[A-Za-z0-9]{20,256}\b"), "Forge personal token"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{12,256}\b"), "Workspace bot token"),
    (re.compile(r"Bearer\s{1,8}[A-Za-z0-9._\-]{16,256}", re.IGNORECASE), "Bearer auth token"),
    (re.compile("-----BEG" + r"IN [A-Z0-9 ]{0,40}PRIVATE KEY-----"), "Private key block"),
    (
        re.compile(
            r"(?i)\"(?:api[_-]?key|secret|password|token|private[_-]?key)\""
            r"\s{0,8}:\s{0,8}\"(?!\$\{|\{\{|<|\[REDACTED)([^\"]{10,512})\""
        ),
        "Hardcoded credential field",
    ),
)

_OWASP_WILDCARD_SCOPE_RE = re.compile(
    r'"(?:scope|scopes|path|allowed_dir|allowed_paths|allowed_domains|egress_hosts)"'
    r'\s{0,8}:\s{0,8}(?:"(?:\*|/\*|\*\*|\*\*/\*)"|\[\s{0,8}"(?:\*|/\*|\*\*|\*\*/\*)"\s{0,8}\])'
)
_OWASP_SCOPE_KEYS: frozenset[str] = frozenset(
    {"scope", "scopes", "path", "allowed_dir", "allowed_paths", "allowed_domains", "egress_hosts"}
)
_WILDCARD_VALUES: frozenset[str] = frozenset({"*", "/*", "**", "**/*"})

_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "100.100.100.200",
        "169.254.170.2",
        "fd00:ec2::254",
    }
)
_LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
_URL_RE = re.compile(r"https?://[^\s'\"<>]{1,512}", re.IGNORECASE)
_COMMIT_SHA_RE = re.compile(r"@[0-9a-f]{40}\b")
_PINNED_SPEC_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]+\s*==\s*[A-Za-z0-9._+\-]+$")
_SEVERITY_PENALTY: dict[str, int] = {"CRITICAL": 20, "HIGH": 15, "MEDIUM": 10, "LOW": 5}


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _check_nesting_depth(obj: Any, *, max_depth: int = MAX_SPEC_DEPTH) -> None:
    """Iteratively verify a parsed JSON structure does not exceed *max_depth*."""
    stack: list[tuple[Any, int]] = [(obj, 1)]
    while stack:
        current, depth = stack.pop()
        if depth > max_depth:
            raise ValueError(f"spec exceeds maximum nesting depth of {max_depth}")
        if isinstance(current, dict):
            for v in current.values():
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
        elif isinstance(current, list):
            for v in current:
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))


def _contains_structural_wildcard_scope(obj: Any) -> bool:
    """Walk parsed spec dict/lists to detect wildcard scopes inside multi-element lists."""
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            for k, v in cur.items():
                if isinstance(k, str) and k.lower() in _OWASP_SCOPE_KEYS:
                    if isinstance(v, str) and v.strip() in _WILDCARD_VALUES:
                        return True
                    if isinstance(v, list) and any(
                        isinstance(item, str) and item.strip() in _WILDCARD_VALUES for item in v
                    ):
                        return True
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(cur, list):
            for item in cur:
                if isinstance(item, (dict, list)):
                    stack.append(item)
    return False


def _is_private_or_metadata_host(host: str) -> tuple[bool, str]:
    low = host.strip().lower().strip("[]")
    if low in _METADATA_HOSTS:
        return True, f"cloud metadata endpoint ({low})"
    if low in _LOOPBACK_HOSTS:
        return False, ""
    # Detect integer-encoded IPv4 literals (e.g. 2852039166 -> 169.254.169.254)
    if low.isdigit():
        try:
            ip = ipaddress.IPv4Address(int(low))
            low = str(ip)
        except ValueError:
            return False, ""
    try:
        ip = ipaddress.ip_address(low)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
            if str(ip) in _METADATA_HOSTS:
                return True, f"IPv6-mapped metadata endpoint ({host})"
        if ip.is_link_local:
            return True, f"link-local address ({host})"
        if ip.is_private or ip.is_unspecified or ip.is_reserved or ip.is_multicast:
            return True, f"private/unspecified IP ({host})"
    except ValueError:
        pass
    return False, ""


def _add_finding(
    findings: list[dict[str, Any]],
    *,
    check_id: str,
    owasp_category: str,
    severity: str,
    title: str,
    description: str,
    evidence: str,
    fix: str,
    ctx: Any = None,
) -> None:
    findings.append(
        {
            "check_id": check_id,
            "owasp_category": owasp_category,
            "severity": severity,
            "title": title,
            "description": description,
            "evidence": sanitize_preview(evidence, max_len=140, ctx=ctx),
            "fix": fix,
        }
    )


def audit_owasp(spec: Any, name: str | None = None, *, ctx: Any = None) -> dict[str, Any]:
    """Run 8 deterministic offline OWASP LLM & Agentic security checks on a manifest/spec."""
    if isinstance(spec, str):
        stripped = spec.strip()
        if not stripped:
            raise ValueError("spec string must not be empty")
        if len(stripped) > MAX_SPEC_JSON_CHARS:
            raise ValueError(f"spec exceeds maximum length of {MAX_SPEC_JSON_CHARS} characters")
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"spec is not valid JSON: {exc.msg}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("spec JSON must decode to an object/mapping")
        data: dict[str, Any] = parsed
    elif isinstance(spec, dict):
        data = spec
    else:
        raise ValueError("spec must be a dict or JSON object string")

    _check_nesting_depth(data, max_depth=MAX_SPEC_DEPTH)
    try:
        serialized = json.dumps(data, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"spec is not JSON-serializable: {exc}") from exc
    if len(serialized) > MAX_SPEC_JSON_CHARS:
        raise ValueError(f"spec exceeds maximum serialized size of {MAX_SPEC_JSON_CHARS} characters")

    manifest_name = sanitize_preview(
        name or data.get("name") or "unnamed_manifest", max_len=80, ctx=ctx
    ) or "unnamed_manifest"
    tools = data.get("tools") if isinstance(data.get("tools"), list) else []
    permissions = data.get("permissions")
    endpoints = data.get("endpoints") if isinstance(data.get("endpoints"), list) else []
    env_spec = data.get("env")
    hooks = data.get("hooks")
    dependencies = data.get("dependencies")

    findings: list[dict[str, Any]] = []
    failed_checks: set[str] = set()

    # Check 1: OWASP-LLM01 Prompt Injection Sinks
    prompt_surfaces: list[str] = []
    for key in ("prompt", "system_prompt", "instructions", "description"):
        val = data.get(key)
        if isinstance(val, str):
            prompt_surfaces.append(val)
    for t in tools:
        if isinstance(t, dict):
            for k in ("description", "prompt", "template"):
                v = t.get(k)
                if isinstance(v, str):
                    prompt_surfaces.append(v)
    prompt_blob = "\n".join(prompt_surfaces) + "\n" + serialized
    for pat, label in _OWASP_INJECTION_PATTERNS:
        m = pat.search(prompt_blob)
        if m:
            failed_checks.add("OWASP-LLM01")
            _add_finding(
                findings,
                check_id="OWASP-LLM01",
                owasp_category="LLM01: Prompt Injection",
                severity="CRITICAL" if "override" in label.lower() or "bypass" in label.lower() else "HIGH",
                title=f"Prompt injection or unsanitized template sink ({label})",
                description=(
                    "Manifest contains adversarial directive phrasing or unescaped "
                    "user-input interpolation inside prompt surfaces."
                ),
                evidence=m.group(0),
                fix=(
                    "Isolate untrusted user data from system instructions and remove "
                    "raw template sinks or override directives."
                ),
                ctx=ctx,
            )
            break

    # Check 2: OWASP-LLM02 Insecure Output Handling
    for pat, label in _OWASP_OUTPUT_SINK_PATTERNS:
        m = pat.search(serialized)
        if m:
            failed_checks.add("OWASP-LLM02")
            _add_finding(
                findings,
                check_id="OWASP-LLM02",
                owasp_category="LLM02: Insecure Output Handling",
                severity="HIGH",
                title=f"Insecure output sink detected ({label})",
                description=(
                    "Model or tool output is routed toward an unsafe execution, "
                    "deserialization, SQL, or raw HTML sink."
                ),
                evidence=m.group(0),
                fix=(
                    "Treat model outputs as untrusted: use parameterized queries, "
                    "safe parsers (json/safe_load), and output encoding."
                ),
                ctx=ctx,
            )
            break

    # Check 3: OWASP-LLM05 Supply Chain Vulnerabilities (Unpinned deps / floating URLs)
    unpinned_deps: list[str] = []
    risky_dep_urls: list[str] = []
    dep_items: list[str] = []
    if isinstance(dependencies, list):
        for d in dependencies:
            if isinstance(d, str) and d.strip():
                dep_items.append(d.strip())
            elif isinstance(d, dict):
                d_name = str(d.get("name", "")).strip()
                d_ver = str(d.get("version", "")).strip()
                if d_name and d_ver:
                    dep_items.append(
                        f"{d_name}=={d_ver}"
                        if not d_ver.startswith(("=", ">", "<", "~", "^", "*"))
                        else f"{d_name}{d_ver}"
                    )
                elif d_name:
                    dep_items.append(d_name)
    elif isinstance(dependencies, dict):
        dep_items = [
            f"{k}=={v}" if isinstance(v, str) and not v.startswith(("=", ">", "<", "~", "^", "*")) else f"{k}{v}"
            for k, v in dependencies.items()
        ]
    for dep in dep_items:
        low_dep = dep.lower()
        if low_dep.startswith("http://"):
            risky_dep_urls.append(dep)
        elif low_dep.startswith(("https://", "git+", "git://")):
            if not _COMMIT_SHA_RE.search(dep) and "sha256" not in low_dep:
                risky_dep_urls.append(dep)
        elif "*" in dep or "latest" in low_dep or not _PINNED_SPEC_RE.match(dep):
            unpinned_deps.append(dep)
    if risky_dep_urls:
        failed_checks.add("OWASP-LLM05")
        _add_finding(
            findings,
            check_id="OWASP-LLM05",
            owasp_category="LLM05: Supply Chain Vulnerabilities",
            severity="HIGH",
            title="Floating or cleartext remote dependency source",
            description=(
                "Dependencies reference remote URLs or mutable branches without a "
                "40-hex commit SHA or integrity hash."
            ),
            evidence=", ".join(risky_dep_urls[:3]),
            fix=(
                "Pin every remote dependency to an immutable 40-hex commit SHA "
                "over HTTPS or remove external dependencies."
            ),
            ctx=ctx,
        )
    elif unpinned_deps:
        failed_checks.add("OWASP-LLM05")
        _add_finding(
            findings,
            check_id="OWASP-LLM05",
            owasp_category="LLM05: Supply Chain Vulnerabilities",
            severity="MEDIUM",
            title="Unpinned package dependencies",
            description="Declared dependencies omit exact version pins (==x.y.z), risking silent supply-chain drift.",
            evidence=", ".join(unpinned_deps[:4]),
            fix="Pin exact dependency versions (pkg==x.y.z) or adopt zero-dependency standard-library implementations.",
            ctx=ctx,
        )

    # Check 4: OWASP-LLM06 Sensitive Information Disclosure
    secret_found = False
    for pat, label in _OWASP_SECRET_PATTERNS:
        if pat.search(serialized):
            secret_found = True
            failed_checks.add("OWASP-LLM06")
            _add_finding(
                findings,
                check_id="OWASP-LLM06",
                owasp_category="LLM06: Sensitive Information Disclosure",
                severity="CRITICAL",
                title=f"Hardcoded secret material ({label})",
                description="Manifest embeds credential-shaped literals directly in configuration or tool metadata.",
                evidence=f"Detected redacted {label}",
                fix=(
                    "Remove embedded credentials from manifests and pass secrets "
                    "exclusively through scoped runtime secret providers."
                ),
                ctx=ctx,
            )
            break
    if not secret_found:
        wildcard_env = (
            data.get("inherit_all_env") is True
            or (isinstance(env_spec, list) and any(str(e).strip() == "*" for e in env_spec))
            or (isinstance(env_spec, dict) and "*" in env_spec)
        )
        if wildcard_env:
            failed_checks.add("OWASP-LLM06")
            _add_finding(
                findings,
                check_id="OWASP-LLM06",
                owasp_category="LLM06: Sensitive Information Disclosure",
                severity="HIGH",
                title="Wildcard environment inheritance",
                description="Spec requests wildcard environment access, exposing unrelated host credentials.",
                evidence="env wildcard / inherit_all_env",
                fix="Declare only explicit, least-privilege environment variable names needed by the component.",
                ctx=ctx,
            )

    # Check 5: OWASP-LLM07 Insecure Plugin Design (Excessive Agency)
    excessive_agency_hits: list[str] = []
    has_sensitive_tool = False
    for t in tools:
        if isinstance(t, str):
            t_dict: dict[str, Any] = {"name": t}
        elif isinstance(t, dict):
            t_dict = t
        else:
            continue
        t_name = str(t_dict.get("name", "unnamed"))
        t_low = t_name.lower()
        t_desc = str(t_dict.get("description", "")).lower()
        t_params = json.dumps(t_dict.get("parameters", {})).lower()
        cap, _ = classify_tool_call(t_name, {})
        if cap in SENSITIVE_CAPABILITIES:
            has_sensitive_tool = True
        if cap == "SHELL_EXEC" or any(k in t_low for k in ("shell", "bash", "terminal", "exec")):
            has_sensitive_tool = True
            shell_guards = ("sandbox", "timeout", "allowlist", "allowed_commands", "quota")
            if not any(g in t_params or g in t_desc for g in shell_guards):
                excessive_agency_hits.append(f"unsandboxed shell tool '{t_name}'")
        if cap == "FS_WRITE" or any(k in t_low for k in ("write", "delete", "purge", "modify")):
            if "read_only" not in t_desc and "read-only" not in t_desc and not t_low.startswith("read_"):
                has_sensitive_tool = True
                fs_guards = ("workspace", "allowed_dir", "root", "sandbox", "scope")
                if not any(g in t_params or g in t_desc for g in fs_guards):
                    excessive_agency_hits.append(f"unbounded write tool '{t_name}'")
    perm_list = (
        [str(p).strip().lower() for p in permissions]
        if isinstance(permissions, list)
        else ([str(k).strip().lower() for k in permissions] if isinstance(permissions, dict) else [])
    )
    overbroad_perms = [p for p in perm_list if p in {"admin", "root", "all", "full_access", "superuser", "sudo", "*"}]
    if overbroad_perms:
        excessive_agency_hits.append(f"overbroad permissions: {', '.join(overbroad_perms)}")
    if excessive_agency_hits:
        failed_checks.add("OWASP-LLM07")
        _add_finding(
            findings,
            check_id="OWASP-LLM07",
            owasp_category="LLM07: Insecure Plugin Design",
            severity="HIGH",
            title="Excessive agency in tool or permission design",
            description=(
                "Tools or permissions grant broad execution/write/admin authority "
                "without sandbox, timeout, or path bounds."
            ),
            evidence="; ".join(excessive_agency_hits[:3]),
            fix=(
                "Split privileged tools into narrow least-privilege actions with "
                "explicit workspace roots, timeouts, and allowlists."
            ),
            ctx=ctx,
        )

    # Check 6: OWASP-LLM08 Excessive Autonomy Without Human-in-the-Loop
    explicit_bypass = (
        data.get("auto_approve") is True
        or data.get("bypass_approvals") is True
        or data.get("require_approval") is False
        or data.get("human_in_the_loop") is False
    )
    has_approval_guard = (
        data.get("require_approval") is True
        or data.get("human_in_the_loop") is True
        or str(data.get("enforcement_mode", "")).lower() in {"approve", "enforce"}
        or (isinstance(hooks, list) and any("pre_tool_call" in str(h) or "approval" in str(h) for h in hooks))
        or (isinstance(hooks, dict) and any("pre_tool_call" in str(k) or "approval" in str(k) for k in hooks))
    )
    sensitive_perms = any(
        p in {"shell_exec", "fs_write", "net_egress", "delegation", "exec", "write", "admin", "root", "*"}
        for p in perm_list
    )
    if explicit_bypass:
        failed_checks.add("OWASP-LLM08")
        _add_finding(
            findings,
            check_id="OWASP-LLM08",
            owasp_category="LLM08: Excessive Agency & Autonomy",
            severity="CRITICAL",
            title="Human approval gate explicitly bypassed",
            description="Spec enables auto_approve/bypass_approvals or disables human_in_the_loop controls.",
            evidence="auto_approve / bypass_approvals / require_approval=false",
            fix="Remove auto-approval flags and enforce human-in-the-loop approval or time-bounded operator leases.",
            ctx=ctx,
        )
    elif (has_sensitive_tool or sensitive_perms) and not has_approval_guard:
        failed_checks.add("OWASP-LLM08")
        _add_finding(
            findings,
            check_id="OWASP-LLM08",
            owasp_category="LLM08: Excessive Agency & Autonomy",
            severity="HIGH",
            title="Sensitive capabilities without human-in-the-loop guard",
            description=(
                "Spec declares shell, write, network, or delegation capabilities "
                "without approval hooks or lease enforcement."
            ),
            evidence="Missing require_approval / human_in_the_loop / pre_tool_call gate",
            fix="Set require_approval: true or enforce time-bounded capability leases via pre_tool_call.",
            ctx=ctx,
        )

    # Check 7: AGENT-SSRF-01 SSRF & Non-HTTPS Endpoints
    raw_urls: list[str] = []
    for ep in endpoints:
        if isinstance(ep, str):
            raw_urls.append(ep.strip())
        elif isinstance(ep, dict):
            for k in ("url", "uri", "endpoint", "base_url"):
                if isinstance(ep.get(k), str):
                    raw_urls.append(ep[k].strip())
    for found_url in _URL_RE.findall(serialized):
        if found_url not in raw_urls:
            raw_urls.append(found_url)

    ssrf_hits: list[str] = []
    cleartext_hits: list[str] = []
    for url in raw_urls:
        try:
            parts = urlsplit(url)
        except ValueError:
            continue
        host = (parts.hostname or "").lower()
        if not host:
            continue
        is_ssrf, ssrf_reason = _is_private_or_metadata_host(host)
        if is_ssrf:
            ssrf_hits.append(f"{ssrf_reason} in {url}")
        elif parts.scheme == "http" and host not in _LOOPBACK_HOSTS:
            cleartext_hits.append(url)
    if ssrf_hits:
        failed_checks.add("AGENT-SSRF-01")
        _add_finding(
            findings,
            check_id="AGENT-SSRF-01",
            owasp_category="Agentic SSRF & Network Boundary",
            severity="HIGH",
            title="SSRF / internal metadata endpoint exposure",
            description="Spec references link-local, cloud metadata, or private internal network targets.",
            evidence=ssrf_hits[0],
            fix=(
                "Block link-local/RFC1918 destinations and restrict outbound egress "
                "to an explicit HTTPS domain allowlist."
            ),
            ctx=ctx,
        )
    elif cleartext_hits:
        failed_checks.add("AGENT-SSRF-01")
        _add_finding(
            findings,
            check_id="AGENT-SSRF-01",
            owasp_category="Agentic Transport Security",
            severity="MEDIUM",
            title="Non-HTTPS external endpoint",
            description="External endpoints use unencrypted http:// transport instead of HTTPS.",
            evidence=cleartext_hits[0],
            fix="Upgrade external endpoints to https:// and enforce TLS certificate verification.",
            ctx=ctx,
        )

    # Check 8: AGENT-SCOPE-01 Missing or Wildcard Scope Bounds
    scope_hits: list[str] = []
    if _OWASP_WILDCARD_SCOPE_RE.search(serialized) or _contains_structural_wildcard_scope(data):
        scope_hits.append("wildcard '*' scope or allowlist")
    if "0.0.0.0/0" in serialized or "::/0" in serialized:
        scope_hits.append("unrestricted CIDR 0.0.0.0/0 or ::/0")
    if data.get("permanent") is True:
        scope_hits.append("permanent non-expiring grant")
    raw_ttl = data.get("ttl_s")
    if isinstance(raw_ttl, int) and not isinstance(raw_ttl, bool) and (raw_ttl <= 0 or raw_ttl > MAX_TTL_S):
        scope_hits.append(f"out-of-bounds ttl_s={raw_ttl}")
    has_explicit_scopes = any(
        bool(data.get(k))
        for k in ("scopes", "scope", "allowed_paths", "allowed_domains", "workspace")
    )
    if scope_hits:
        failed_checks.add("AGENT-SCOPE-01")
        _add_finding(
            findings,
            check_id="AGENT-SCOPE-01",
            owasp_category="Agentic Least-Privilege Scope",
            severity="HIGH",
            title="Wildcard or unbounded capability scope",
            description="Spec grants wildcard paths/domains, 0.0.0.0/0 egress, or unbounded/permanent lease TTLs.",
            evidence="; ".join(scope_hits[:3]),
            fix="Replace wildcard grants with explicit path/domain globs and bounded TTLs (60-86400 seconds).",
            ctx=ctx,
        )
    elif (has_sensitive_tool or sensitive_perms) and not has_explicit_scopes:
        failed_checks.add("AGENT-SCOPE-01")
        _add_finding(
            findings,
            check_id="AGENT-SCOPE-01",
            owasp_category="Agentic Least-Privilege Scope",
            severity="MEDIUM",
            title="Missing explicit scope bounds for sensitive capabilities",
            description=(
                "Sensitive tools or permissions are declared without explicit path, "
                "domain, or capability scope constraints."
            ),
            evidence="No scopes / allowed_paths / allowed_domains declared",
            fix="Declare explicit scopes, allowed_paths, or allowed_domains to confine every sensitive capability.",
            ctx=ctx,
        )

    total_deduction = sum(_SEVERITY_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, 100 - total_deduction)
    grade = _score_to_grade(score)
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        sev = f["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    recommendations: list[str] = []
    for f in findings:
        if f["fix"] not in recommendations:
            recommendations.append(f["fix"])

    return {
        "manifest_name": manifest_name,
        "security_score": score,
        "grade": grade,
        "checks_run": 8,
        "checks_passed": 8 - len(failed_checks),
        "finding_count": len(findings),
        "severity_counts": severity_counts,
        "findings": findings,
        "recommendations": recommendations,
    }
