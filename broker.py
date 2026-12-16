"""Pure-Python HMAC-SHA256 Capability Lease Broker & OWASP Manifest Auditor.

Stores durable state strictly under ``<HERMES_HOME>/plugin-data/capability-leases/``:
- ``signing.key`` (0o600 local HMAC-SHA256 integrity key, created atomically on first grant)
- ``leases.db`` (0o600 SQLite WAL store holding signed leases and redacted audit telemetry)

Zero third-party dependencies — Python 3.10+ standard library only.
"""

from __future__ import annotations

import contextlib
import errno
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
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, TypeVar
from urllib.parse import unquote, urlsplit

PLUGIN_NAME = "capability-leases"
PLUGIN_VERSION = "1.1.1"

_T = TypeVar("_T")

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
MAX_TTL_SECONDS = MAX_TTL_S
DEFAULT_TTL_S = 900
DEFAULT_AUDIT_CMD_LIMIT = 10
MAX_AUDIT_CMD_LIMIT = 50
MAX_AUDIT_ROWS = 5000
MAX_LEASE_ROWS = 2000
MAX_LEASE_ID_LEN = 64
MAX_SCOPE_LEN = 256
MAX_NOTE_LEN = 240
MAX_PREVIEW_LEN = 160
MAX_PREVIEW_INPUT_LEN = 32_768
MAX_TARGET_MATCH_LEN = 4096
MAX_SPEC_JSON_CHARS = 256_000
MAX_SPEC_DEPTH = 24
MAX_SPEC_NODES = 50_000
MAX_YAML_LINES = 5000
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

# Fallback redaction regexes (strictly bounded quantifiers for ReDoS safety; assembled
# cleanly to avoid static false positives).
_PEM_BEGIN_RE = re.compile("-----BEG" + r"IN [A-Z0-9 ]{0,40}PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----")
_CONTROL_WS_RE = re.compile(r"[\r\n\t\x00-\x1f\x7f]{1,32768}")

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

_V4A_PATCH_PREFIXES: tuple[str, ...] = (
    "Update File:",
    "Add File:",
    "Delete File:",
    "Move to:",
)
_SHELL_CHAIN_TOKENS: tuple[str, ...] = ("&&", "||", ";", "|", "$(", "`", "<(", ">(", "\n", "\r")
_WIN_DRIVE_RE = re.compile(r"^([A-Za-z]:)(/[^\x00]{0,4096})?$")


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


def _redact_pem_blocks(text: str) -> str:
    """Linear-time O(N) redaction of PEM private-key blocks and standalone headers."""
    if "PRIVATE KEY-----" not in text:
        return text
    out: list[str] = []
    pos = 0
    n = len(text)
    while pos < n:
        m_begin = _PEM_BEGIN_RE.search(text, pos)
        if m_begin is None:
            out.append(text[pos:])
            break
        out.append(text[pos : m_begin.start()])
        after_begin = m_begin.end()
        window_end = min(n, after_begin + 16384)
        m_next_begin = _PEM_BEGIN_RE.search(text, after_begin, window_end)
        search_limit = m_next_begin.start() if m_next_begin is not None else window_end
        m_end = _PEM_END_RE.search(text, after_begin, search_limit)
        out.append("[REDACTED_PRIVATE_KEY]")
        pos = m_end.end() if m_end is not None else after_begin
    return "".join(out)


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
    text = _redact_pem_blocks(text)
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
    input_cap = max(max_len * 4, MAX_PREVIEW_INPUT_LEN)
    if len(raw) > input_cap:
        raw = raw[:input_cap]
    redacted = redact_text(raw, ctx=ctx, scrub_home_paths=True)
    compact = _CONTROL_WS_RE.sub(" ", redacted).strip()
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


_SCHEMA_SQL = """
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


class _CorruptDBError(sqlite3.DatabaseError):
    """Internal marker raised when SQLite integrity checks report corruption."""


def _check_db_symlinks(db_path: Path) -> None:
    """Refuse symlinks on leases.db and SQLite WAL/SHM sidecars without creating files."""
    for suffix, label in (("", "leases.db"), ("-wal", "leases.db-wal"), ("-shm", "leases.db-shm")):
        cand = Path(f"{db_path}{suffix}") if suffix else db_path
        _refuse_symlink(cand, label)


def _is_corruption_error(exc: BaseException) -> bool:
    """Return True if *exc* indicates SQLite database or WAL file corruption."""
    if isinstance(exc, _CorruptDBError):
        return True
    if not isinstance(exc, sqlite3.DatabaseError):
        return False
    err_code = getattr(exc, "sqlite_errorcode", None)
    if err_code in {11, 26}:  # SQLITE_CORRUPT, SQLITE_NOTADB
        return True
    err_name = str(getattr(exc, "sqlite_errorname", "") or "").upper()
    if "CORRUPT" in err_name or "NOTADB" in err_name:
        return True
    msg = str(exc).lower()
    if any(tok in msg for tok in ("locked", "busy", "readonly", "permission", "disk full")):
        return False
    if type(exc) is sqlite3.DatabaseError:
        return True
    return any(
        tok in msg
        for tok in (
            "not a database",
            "malformed",
            "corrupt",
            "disk image",
            "file is encrypted",
            "damaged",
            "invalid page",
        )
    )


def _tighten_file_mode_0600(path: Path) -> None:
    """Best-effort 0o600 permission tightening without following symlinks."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), os.O_RDONLY | o_nofollow)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
    except OSError:
        pass


def _quarantine_corrupt_db(db_path: Path) -> list[Path]:
    """Rename corrupt leases.db (plus optional -wal/-shm) to ``<name>.corrupt.<utc_timestamp>``."""
    _check_db_symlinks(db_path)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if os.path.lexists(db_path.with_name(f"{db_path.name}.corrupt.{stamp}")):
        stamp = f"{stamp}_{secrets.token_hex(3)}"

    quarantined: list[Path] = []
    for suffix, label in (("", "leases.db"), ("-wal", "leases.db-wal"), ("-shm", "leases.db-shm")):
        src = Path(f"{db_path}{suffix}") if suffix else db_path
        if not os.path.lexists(src):
            continue
        _refuse_symlink(src, label)
        st = os.lstat(src)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Refusing non-regular file for {label}")
        dst = src.with_name(f"{src.name}.corrupt.{stamp}")
        os.replace(str(src), str(dst))
        _tighten_file_mode_0600(dst)
        quarantined.append(dst)
    return quarantined


def _validate_db_files(db_path: Path) -> None:
    """Refuse symlinks on leases.db and SQLite WAL/SHM sidecars; create leases.db atomically at 0o600."""
    _check_db_symlinks(db_path)

    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    if os.path.lexists(db_path):
        st = os.lstat(db_path)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("Refusing non-regular file for leases.db")
        if stat.S_IMODE(st.st_mode) != 0o600:
            _tighten_file_mode_0600(db_path)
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


def _check_integrity_conn(conn: sqlite3.Connection) -> None:
    """Run ``PRAGMA integrity_check(1)`` and raise ``_CorruptDBError`` if not ok."""
    row = conn.execute("PRAGMA integrity_check(1)").fetchone()
    if row is None or str(row[0]).strip().lower() != "ok":
        detail = str(row[0]) if row is not None else "empty integrity_check result"
        raise _CorruptDBError(f"SQLite integrity check failed: {detail}")


_SQLITE_MAGIC_HEADER = b"SQLite format 3\x00"


def _verify_sqlite_header_nofollow(db_path: Path) -> None:
    """Reject non-empty files lacking the SQLite 3 magic header before SQLite touches sidecars."""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(db_path), os.O_RDONLY | o_nofollow)
    except FileNotFoundError:
        return
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PermissionError("Refusing symlink for leases.db") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("Refusing non-regular file for leases.db")
        if st.st_size == 0:
            return
        header = os.read(fd, len(_SQLITE_MAGIC_HEADER))
        if header != _SQLITE_MAGIC_HEADER:
            raise _CorruptDBError("leases.db has invalid SQLite magic header")
    finally:
        os.close(fd)


def _open_and_init_db_once(db_path: Path) -> sqlite3.Connection:
    """Validate DB files, open SQLite, verify ``PRAGMA integrity_check(1)``, and initialize schema."""
    _validate_db_files(db_path)
    _verify_sqlite_header_nofollow(db_path)
    conn = sqlite3.connect(str(db_path), timeout=5.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA busy_timeout=5000")
        _check_integrity_conn(conn)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
        except sqlite3.Error as exc:
            if _is_corruption_error(exc):
                raise
        try:
            conn.execute("PRAGMA synchronous=NORMAL")
        except sqlite3.Error as exc:
            if _is_corruption_error(exc):
                raise
        conn.executescript(_SCHEMA_SQL)
        for suffix in ("-wal", "-shm"):
            sidecar = Path(f"{db_path}{suffix}")
            if os.path.lexists(sidecar):
                _tighten_file_mode_0600(sidecar)
        return conn
    except Exception:
        with contextlib.suppress(Exception):
            conn.close()
        raise


def _initialize_clean_after_quarantine(db_path: Path, quarantined: list[Path]) -> sqlite3.Connection:
    """Re-initialize a clean empty SQLite ledger after quarantining a corrupt file."""
    conn = _open_and_init_db_once(db_path)
    try:
        target_name = quarantined[0].name if quarantined else db_path.name
        _insert_audit_event_conn(
            conn,
            ts=int(time.time()),
            tool_name="capability-leases",
            capability="SYSTEM",
            target=target_name,
            lease_id=None,
            verdict="db_quarantined",
            mode="audit",
            status="fail_closed_reset",
        )
        conn.commit()
        return conn
    except Exception:
        with contextlib.suppress(Exception):
            conn.close()
        raise


def _connect(data_dir: Path | None = None) -> sqlite3.Connection:
    """Validate storage paths, open SQLite WAL store with integrity check, and auto-quarantine if corrupt."""
    db_path = get_db_path(data_dir)
    try:
        return _open_and_init_db_once(db_path)
    except sqlite3.DatabaseError as exc:
        if not _is_corruption_error(exc):
            raise
        quarantined = _quarantine_corrupt_db(db_path)
        return _initialize_clean_after_quarantine(db_path, quarantined)


def _run_db_op(data_dir: Path | None, op: Callable[[sqlite3.Connection], _T]) -> _T:
    """Execute *op* under ``_LOCK`` with automatic corrupt-DB quarantine and fail-closed empty reset."""
    with _LOCK:
        conn: sqlite3.Connection | None = _connect(data_dir)
        try:
            try:
                return op(conn)
            except sqlite3.DatabaseError as exc:
                if not _is_corruption_error(exc):
                    raise
                with contextlib.suppress(Exception):
                    conn.close()
                conn = None
                db_path = get_db_path(data_dir)
                quarantined = _quarantine_corrupt_db(db_path)
                conn = _initialize_clean_after_quarantine(db_path, quarantined)
                return op(conn)
        finally:
            if conn is not None:
                with contextlib.suppress(Exception):
                    conn.close()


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
    # Refuse parent-directory traversal segments inside scope patterns (filesystem and URL paths)
    slash_norm = cleaned.replace("\\", "/")
    if "://" in slash_norm:
        try:
            u_path = unquote(urlsplit(slash_norm).path or "")
        except ValueError as exc:
            raise ValueError("scope URL is malformed") from exc
        if "\x00" in u_path or any(seg == ".." for seg in u_path.split("/")):
            raise ValueError("scope must not contain '..' path traversal segments")
    elif any(seg == ".." for seg in slash_norm.split("/")):
        raise ValueError("scope must not contain '..' path traversal segments")
    return redact_text(cleaned, scrub_home_paths=False)


_GlobToken = tuple[str, Any]


def _tokenize_glob(pattern: str) -> list[_GlobToken]:
    """Tokenize a glob pattern into ``*``, ``?``, literal, and POSIX ``[...]`` class tokens in O(M)."""
    tokens: list[_GlobToken] = []
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "*":
            if not tokens or tokens[-1][0] != "star":
                tokens.append(("star", None))
            i += 1
        elif ch == "?":
            tokens.append(("any", None))
            i += 1
        elif ch == "[":
            j = i + 1
            negated = False
            if j < n and pattern[j] in ("!", "^"):
                negated = True
                j += 1
            body_start = j
            if j < n and pattern[j] == "]":
                j += 1
            close = pattern.find("]", j)
            if close == -1:
                tokens.append(("lit", "["))
                i += 1
                continue
            body = pattern[body_start:close]
            chars: set[str] = set()
            ranges: list[tuple[str, str]] = []
            k = 0
            m = len(body)
            while k < m:
                if k + 2 < m and body[k + 1] == "-":
                    lo = body[k]
                    hi = body[k + 2]
                    if ord(lo) <= ord(hi):
                        ranges.append((lo, hi))
                    k += 3
                else:
                    chars.add(body[k])
                    k += 1
            tokens.append(("class", (negated, frozenset(chars), tuple(ranges))))
            i = close + 1
        else:
            tokens.append(("lit", ch))
            i += 1
    return tokens


def _match_glob_token(kind: str, val: Any, ch: str) -> bool:
    """Evaluate a single non-star glob token against one character."""
    if kind == "any":
        return True
    if kind == "lit":
        return ch == val
    negated, chars, ranges = val
    hit = ch in chars or any(lo <= ch <= hi for lo, hi in ranges)
    return not hit if negated else hit


def _glob_match(text: str, pattern: str) -> bool:
    """Pure-Python O(N*M) ReDoS-free case-sensitive glob matcher.

    Natively supports ``*``, ``?``, and POSIX character classes (``[abc]``, ``[a-z]``,
    ``[!a-z]``, ``[^a-z]``, leading literal ``]``, unclosed ``[`` as literal, and safe
    empty handling of reversed ranges) with zero regex calls and zero exponential or
    polynomial backtracking.
    """
    if not isinstance(text, str) or not isinstance(pattern, str):
        return False
    if len(text) > MAX_TARGET_MATCH_LEN or len(pattern) > MAX_SCOPE_LEN:
        return False

    tokens = _tokenize_glob(pattern)
    ti = 0
    pi = 0
    star_pi = -1
    star_ti = 0
    t_len = len(text)
    p_len = len(tokens)

    while ti < t_len:
        if pi < p_len:
            kind, val = tokens[pi]
            if kind == "star":
                star_pi = pi
                star_ti = ti
                pi += 1
                continue
            if _match_glob_token(kind, val, text[ti]):
                ti += 1
                pi += 1
                continue
        if star_pi != -1:
            pi = star_pi + 1
            star_ti += 1
            ti = star_ti
        else:
            return False

    while pi < p_len and tokens[pi][0] == "star":
        pi += 1
    return pi == p_len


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

    # Percent-decode and normalize URL paths so "/repos/a/%2e%2e/%2e%2e/admin" becomes "/admin".
    decoded_t_path = unquote(t_parts.path or "/")
    if "\x00" in decoded_t_path:
        return False
    t_path = posixpath.normpath(decoded_t_path.replace("\\", "/"))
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

    def _op(conn: sqlite3.Connection) -> None:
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

    _run_db_op(data_dir, _op)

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


def _existing_db_path_readonly(data_dir: Path | None = None) -> Path | None:
    """Validate symlinks without creating directories; return db_path if it exists, else None."""
    resolved_dir = _resolve_data_dir(data_dir, create=False)
    db_path = resolved_dir / "leases.db"
    _check_db_symlinks(db_path)
    if not os.path.lexists(db_path):
        return None
    return db_path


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

    if _existing_db_path_readonly(data_dir) is None:
        return {
            "valid": False,
            "signature_valid": False,
            "lease_id": clean_id,
            "reason": "not_found",
        }

    row = _run_db_op(
        data_dir,
        lambda conn: conn.execute(
            "SELECT * FROM leases WHERE lease_id = ?",
            (clean_id,),
        ).fetchone(),
    )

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

    if _existing_db_path_readonly(data_dir) is None:
        return {"found": False, "revoked": False, "lease_id": clean_id}

    def _op(conn: sqlite3.Connection) -> dict[str, Any]:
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

    return _run_db_op(data_dir, _op)


def renew_lease(
    lease_id: str,
    extra_seconds: int,
    *,
    max_ttl_seconds: int = MAX_TTL_SECONDS,
    renewed_by: str = "operator",
    now: int | None = None,
    ctx: Any = None,
    data_dir: Path | None = None,
) -> dict[str, Any]:
    """Extend an active, non-revoked, non-expired, HMAC-valid lease by *extra_seconds*.

    Recomputes and persists the HMAC-SHA256 signature over the updated ``expires_at``
    and records a ``renewed`` audit entry. Rejects expired, revoked, tampered, unknown,
    non-positive, or over-cap renewals cleanly.
    """
    clean_id = validate_lease_id(lease_id)
    if (
        isinstance(max_ttl_seconds, bool)
        or not isinstance(max_ttl_seconds, int)
        or max_ttl_seconds < 1
        or max_ttl_seconds > MAX_TTL_SECONDS
    ):
        raise ValueError(f"max_ttl_seconds must be an integer between 1 and {MAX_TTL_SECONDS}")
    if isinstance(extra_seconds, bool) or not isinstance(extra_seconds, int):
        raise ValueError(f"extra_seconds must be a positive integer between 1 and {max_ttl_seconds}")
    if extra_seconds < 1:
        raise ValueError(f"extra_seconds must be positive (got {extra_seconds})")
    if extra_seconds > max_ttl_seconds:
        raise ValueError(
            f"extra_seconds ({extra_seconds}s) exceeds max_ttl_seconds ({max_ttl_seconds}s)"
        )

    current_ts = int(time.time() if now is None else now)
    clean_actor = sanitize_preview(renewed_by or "operator", max_len=64, ctx=ctx) or "operator"

    if _existing_db_path_readonly(data_dir) is None:
        return {"found": False, "renewed": False, "lease_id": clean_id, "reason": "not_found"}

    key = _load_or_create_signing_key(create=False, data_dir=data_dir)

    def _op(conn: sqlite3.Connection) -> dict[str, Any]:
        row = conn.execute(
            "SELECT * FROM leases WHERE lease_id = ?",
            (clean_id,),
        ).fetchone()
        if row is None:
            return {"found": False, "renewed": False, "lease_id": clean_id, "reason": "not_found"}

        evaluated = _evaluate_lease_row(row, key, now=current_ts)
        if not evaluated["signature_valid"] or evaluated["status"] != "active":
            return {
                "found": True,
                "renewed": False,
                "lease_id": clean_id,
                "capability": evaluated["capability"],
                "scope": evaluated["scope"],
                "status": evaluated["status"],
                "reason": evaluated["reason"],
            }

        if key is None:
            return {
                "found": True,
                "renewed": False,
                "lease_id": clean_id,
                "capability": evaluated["capability"],
                "scope": evaluated["scope"],
                "status": "unverifiable",
                "reason": "signing_key_missing",
            }
        old_expires_at = int(row["expires_at"])
        new_expires_at = old_expires_at + extra_seconds
        new_remaining_s = new_expires_at - current_ts
        if new_remaining_s > max_ttl_seconds:
            raise ValueError(
                f"Renewal would extend remaining TTL to {new_remaining_s}s, "
                f"exceeding max_ttl_seconds ({max_ttl_seconds}s)"
            )

        row_cap = str(row["capability"])
        row_scope = str(row["scope"])
        issued_by = str(row["issued_by"])
        issued_at = int(row["issued_at"])
        new_sig = compute_hmac(
            key,
            clean_id,
            row_cap,
            row_scope,
            issued_at,
            new_expires_at,
            issued_by=issued_by,
        )

        conn.execute(
            "UPDATE leases SET expires_at = ?, hmac_sig = ? WHERE lease_id = ? AND revoked_at IS NULL",
            (new_expires_at, new_sig, clean_id),
        )
        _insert_audit_event_conn(
            conn,
            ts=current_ts,
            tool_name="/leases renew" if clean_actor == "operator" else "lease_renew",
            capability=row_cap,
            target=row_scope,
            lease_id=clean_id,
            verdict="renewed",
            mode="audit",
            status=f"+{extra_seconds}s:{clean_actor}",
            ctx=ctx,
        )
        conn.commit()
        return {
            "found": True,
            "renewed": True,
            "lease_id": clean_id,
            "capability": row_cap,
            "scope": row_scope,
            "issued_by": issued_by,
            "issued_at": issued_at,
            "previous_expires_at": old_expires_at,
            "expires_at": new_expires_at,
            "extra_seconds": extra_seconds,
            "ttl_remaining_s": max(0, new_expires_at - current_ts),
            "hmac_sig": new_sig,
            "status": "active",
        }

    return _run_db_op(data_dir, _op)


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
    ``(None, first_unleased_target)`` otherwise. If ``leases.db`` exists and is
    corrupt, it is auto-quarantined and re-initialized empty (fail-closed).
    """
    norm_cap = normalize_capability(capability)
    if norm_cap is None:
        return None, targets[0] if targets else None
    effective_targets = [t for t in targets if isinstance(t, str)] or ["*"]
    current_ts = int(time.time() if now is None else now)

    db_path = _existing_db_path_readonly(data_dir)
    key = _load_or_create_signing_key(create=False, data_dir=data_dir)
    if db_path is None:
        return None, effective_targets[0]
    if key is None:
        # Still inspect an existing leases.db so corruption is quarantined fail-closed.
        _run_db_op(data_dir, lambda _conn: None)
        return None, effective_targets[0]

    rows = _run_db_op(
        data_dir,
        lambda conn: conn.execute(
            """
            SELECT * FROM leases
            WHERE capability = ? AND revoked_at IS NULL AND expires_at > ?
            ORDER BY expires_at DESC
            """,
            (norm_cap, current_ts),
        ).fetchall(),
    )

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

    if _existing_db_path_readonly(data_dir) is None:
        return {
            "leases": [],
            "count": 0,
            "total_stored": 0,
            "status_counts": {"active": 0, "expired": 0, "revoked": 0, "tampered": 0, "unverifiable": 0},
            "audit_summary": {
                "counts_by_verdict": {},
                "total_events": 0,
                "recent": [],
            },
        }

    key = _load_or_create_signing_key(create=False, data_dir=data_dir)

    def _op(conn: sqlite3.Connection) -> tuple[list[sqlite3.Row], list[sqlite3.Row], list[sqlite3.Row]]:
        if norm_cap:
            lease_rows = conn.execute(
                "SELECT * FROM leases WHERE capability = ? ORDER BY issued_at DESC",
                (norm_cap,),
            ).fetchall()
        else:
            lease_rows = conn.execute("SELECT * FROM leases ORDER BY issued_at DESC").fetchall()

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
        return lease_rows, verdict_rows, recent_rows

    rows, verdict_rows, recent_rows = _run_db_op(data_dir, _op)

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


def get_audit_log(
    *,
    limit: int = DEFAULT_AUDIT_CMD_LIMIT,
    data_dir: Path | None = None,
) -> dict[str, Any]:
    """Read-only retrieval of recent redacted audit entries.

    Never creates directories or SQLite files when the lease ledger does not exist yet.
    """
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 100:
        raise ValueError("limit must be an integer between 1 and 100")

    if _existing_db_path_readonly(data_dir) is None:
        return {
            "ledger_exists": False,
            "counts_by_verdict": {},
            "total_events": 0,
            "events": [],
        }

    def _op(conn: sqlite3.Connection) -> tuple[list[sqlite3.Row], list[sqlite3.Row]]:
        verdict_rows = conn.execute(
            "SELECT verdict, COUNT(*) AS cnt FROM audit_log GROUP BY verdict"
        ).fetchall()
        recent_rows = conn.execute(
            """
            SELECT ts, tool_name, capability, target_preview, lease_id, verdict, mode, duration_ms, status
            FROM audit_log
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return verdict_rows, recent_rows

    verdict_rows, recent_rows = _run_db_op(data_dir, _op)
    audit_counts = {str(r["verdict"]): int(r["cnt"]) for r in verdict_rows}
    events = [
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
        "ledger_exists": True,
        "counts_by_verdict": audit_counts,
        "total_events": sum(audit_counts.values()),
        "events": events,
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

    def _op(conn: sqlite3.Connection) -> None:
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

    _run_db_op(data_dir, _op)


def _extract_first_key_strs(args: dict[str, Any], keys: tuple[str, ...]) -> list[str]:
    """Extract all non-empty string targets from the first present key in *keys*."""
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


def _extract_combined_strs(args: dict[str, Any], keys: tuple[str, ...]) -> list[str]:
    """Extract deduplicated non-empty string targets across ALL present keys in *keys*."""
    found: list[str] = []
    seen: set[str] = set()
    for key in keys:
        val = args.get(key)
        if isinstance(val, str):
            item = val.strip()
            if item and item not in seen:
                seen.add(item)
                found.append(item)
        elif isinstance(val, list):
            for entry in val:
                if isinstance(entry, str):
                    item = entry.strip()
                    if item and item not in seen:
                        seen.add(item)
                        found.append(item)
    return found


def _extract_v4a_patch_paths(raw_patch: str) -> list[str]:
    """Linear-time, zero-regex extractor for all file paths inside a V4A patch payload."""
    paths: list[str] = []
    seen: set[str] = set()
    for line in raw_patch.splitlines():
        if not line.startswith("***"):
            continue
        rest = line[3:].lstrip(" \t")
        for prefix in _V4A_PATCH_PREFIXES:
            if rest.startswith(prefix):
                candidate = rest[len(prefix) :].strip()
                if candidate and candidate not in seen:
                    seen.add(candidate)
                    paths.append(candidate)
                break
    return paths


def classify_tool_call_targets(tool_name: str, args: Any = None) -> tuple[str | None, list[str]]:
    """Map a Hermes tool invocation to ``(capability, targets)``.

    Extracts EVERY target for batch and multi-path tools (``web_extract.urls``, V4A ``patch``,
    ``move_file``/``rename_file`` source+destination, ``delegate_task.tasks``,
    ``skill_manage.operations``, ``browser_exec.code``) even when decoy single-target keys
    are also supplied, so a single leased target cannot smuggle unleased targets in the same call.
    """
    if not isinstance(tool_name, str) or not tool_name.strip():
        return None, []
    low = tool_name.strip().lower()
    if low in EXEMPT_INSPECTION_TOOLS or low in LEASE_MANAGEMENT_TOOLS:
        return None, []

    arg_map = args if isinstance(args, dict) else {}

    if low in _SHELL_EXACT or any(tok in low for tok in ("terminal", "shell", "subprocess")):
        targets = _extract_first_key_strs(
            arg_map, ("command", "cmd", "code", "script", "data", "action", "session_id", "workdir")
        )
        return "SHELL_EXEC", targets or [low]

    if low in _FS_WRITE_EXACT or low.startswith(("write_", "edit_", "patch_", "delete_", "remove_")):
        targets = _extract_combined_strs(
            arg_map, ("path", "file_path", "target_path", "destination", "src", "source", "dst", "filename")
        )
        if not targets:
            targets = _extract_first_key_strs(arg_map, ("name",))
        if low in {"patch", "apply_patch"}:
            raw_patch = arg_map.get("patch")
            if isinstance(raw_patch, str) and raw_patch.strip():
                for v4a_path in _extract_v4a_patch_paths(raw_patch):
                    if v4a_path not in targets:
                        targets.append(v4a_path)
        if low == "skill_manage":
            ops = arg_map.get("operations")
            if isinstance(ops, list):
                for op in ops:
                    if isinstance(op, dict) and isinstance(op.get("name"), str) and op["name"].strip():
                        op_name = op["name"].strip()
                        if op_name not in targets:
                            targets.append(op_name)
        return "FS_WRITE", targets or ["*"]

    if low in _FS_READ_EXACT or low.startswith(("read_", "list_dir", "search_files", "find_file")):
        targets = _extract_combined_strs(arg_map, ("path", "file_path", "directory", "dir"))
        if not targets:
            targets = _extract_first_key_strs(arg_map, ("pattern", "target", "name", "category"))
        return "FS_READ", targets or ["*"]

    if low in _NET_EGRESS_EXACT or low.startswith(("browser_", "web_", "http_", "fetch_")):
        targets = _extract_combined_strs(arg_map, ("url", "urls", "uri", "endpoint", "host", "domain"))
        if low.startswith("browser_"):
            code = arg_map.get("code")
            if isinstance(code, str) and code.strip():
                urls_in_code = _URL_RE.findall(code[:MAX_SPEC_JSON_CHARS])
                for raw_u in urls_in_code:
                    cleaned_u = raw_u.rstrip(").,;'\"")
                    if cleaned_u and cleaned_u not in targets:
                        targets.append(cleaned_u)
                if not targets:
                    targets = [low]
        if not targets:
            targets = _extract_first_key_strs(arg_map, ("query",))
        return "NET_EGRESS", targets or ["*"]

    if low in _DELEGATION_EXACT or low.startswith(("delegate_", "subagent_")):
        targets = _extract_first_key_strs(
            arg_map, ("goal", "task", "prompt", "action", "agent", "target", "name", "job_id")
        )
        tasks = arg_map.get("tasks")
        if isinstance(tasks, list):
            for t in tasks:
                if isinstance(t, dict) and isinstance(t.get("goal") or t.get("task"), str):
                    goal = str(t.get("goal") or t.get("task")).strip()
                    if goal and goal not in targets:
                        targets.append(goal)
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
_PINNED_SPEC_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,128}[ \t]{0,8}==[ \t]{0,8}[A-Za-z0-9._+\-]{1,64}$")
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


def _check_nesting_depth(
    obj: Any,
    *,
    max_depth: int = MAX_SPEC_DEPTH,
    max_nodes: int = MAX_SPEC_NODES,
) -> None:
    """Iteratively verify a parsed structure does not exceed *max_depth* or *max_nodes*."""
    stack: list[tuple[Any, int]] = [(obj, 1)]
    visited = 0
    while stack:
        current, depth = stack.pop()
        visited += 1
        if visited > max_nodes:
            raise ValueError(f"spec exceeds maximum node count of {max_nodes}")
        if depth > max_depth:
            raise ValueError(f"spec exceeds maximum nesting depth of {max_depth}")
        if isinstance(current, dict):
            for v in current.values():
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
                else:
                    visited += 1
                    if visited > max_nodes:
                        raise ValueError(f"spec exceeds maximum node count of {max_nodes}")
        elif isinstance(current, list):
            for v in current:
                if isinstance(v, (dict, list)):
                    stack.append((v, depth + 1))
                else:
                    visited += 1
                    if visited > max_nodes:
                        raise ValueError(f"spec exceeds maximum node count of {max_nodes}")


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


_YAML_INT_RE = re.compile(r"^[+-]?[0-9]{1,32}$")
_YAML_FLOAT_RE = re.compile(r"^[+-]?(?:[0-9]{1,32}\.[0-9]{0,32}|\.[0-9]{1,32})(?:[eE][+-]?[0-9]{1,4})?$")
_YAML_BLOCK_SCALAR_INDICATORS: frozenset[str] = frozenset({"|", "|-", "|+", ">", ">-", ">+"})
_SECRET_CONFIG_KEY_RE = re.compile(
    r"(?i)(?:^|_)(?:api[_-]?key|secret|password|passwd|token|private[_-]?key)(?:$|_)"
)


def _strip_yaml_comment(line: str) -> str:
    """Strip an unquoted YAML comment (``#`` at col 0 or preceded by whitespace)."""
    in_single = False
    in_double = False
    escape = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_double:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                if i + 1 < n and line[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
        i += 1
    return line


def _find_unquoted_colon(text: str) -> int:
    """Find the first YAML mapping ``:`` (followed by whitespace or EOL) at nesting depth 0."""
    in_single = False
    in_double = False
    escape = False
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_double:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth = max(0, depth - 1)
        elif ch == ":" and depth == 0:
            if i + 1 == n or text[i + 1] in " \t":
                return i
        i += 1
    return -1


def _split_yaml_flow_items(inner: str) -> list[str]:
    """Split comma-separated items inside a YAML flow sequence/mapping at depth 0."""
    items: list[str] = []
    start = 0
    in_single = False
    in_double = False
    escape = False
    depth = 0
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if in_double:
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_double = False
            i += 1
            continue
        if in_single:
            if ch == "'":
                if i + 1 < n and inner[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
            i += 1
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
            if depth < 0:
                raise ValueError("Unbalanced closing bracket in YAML flow collection")
        elif ch == "," and depth == 0:
            part = inner[start:i].strip()
            if part:
                items.append(part)
            start = i + 1
        i += 1
    if in_single or in_double or depth != 0:
        raise ValueError("Unclosed quote or bracket in YAML flow collection")
    tail = inner[start:].strip()
    if tail:
        items.append(tail)
    return items


def _parse_yaml_scalar(raw: str, *, depth: int = 1) -> Any:
    """Parse a YAML scalar or inline flow collection without PyYAML."""
    if depth > MAX_SPEC_DEPTH:
        raise ValueError(f"YAML spec exceeds maximum nesting depth of {MAX_SPEC_DEPTH}")
    s = raw.strip()
    if not s or s in {"null", "Null", "NULL", "~"}:
        return None
    if s in {"true", "True", "TRUE"}:
        return True
    if s in {"false", "False", "FALSE"}:
        return False
    if s.startswith('"'):
        if len(s) < 2 or not s.endswith('"'):
            raise ValueError("Unclosed double-quoted YAML string")
        try:
            return json.loads(s)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Invalid double-quoted YAML string: {exc.msg}") from exc
    if s.startswith("'"):
        if len(s) < 2 or not s.endswith("'"):
            raise ValueError("Unclosed single-quoted YAML string")
        inner = s[1:-1]
        # Verify no unescaped lone single quote inside
        j = 0
        while j < len(inner):
            if inner[j] == "'":
                if j + 1 < len(inner) and inner[j + 1] == "'":
                    j += 2
                    continue
                raise ValueError("Invalid single-quoted YAML string")
            j += 1
        return inner.replace("''", "'")
    if s.startswith("["):
        if not s.endswith("]"):
            raise ValueError("Unclosed YAML flow sequence")
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(item, depth=depth + 1) for item in _split_yaml_flow_items(inner)]
    if s.startswith("{"):
        if not s.endswith("}"):
            raise ValueError("Unclosed YAML flow mapping")
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for item in _split_yaml_flow_items(inner):
            colon = _find_unquoted_colon(item)
            if colon == -1:
                raise ValueError(f"Invalid YAML flow mapping entry: {item[:40]}")
            k_val = _parse_yaml_scalar(item[:colon], depth=depth + 1)
            v_val = _parse_yaml_scalar(item[colon + 1 :], depth=depth + 1)
            out[str(k_val)] = v_val
        return out
    if _YAML_INT_RE.match(s):
        return int(s)
    if _YAML_FLOAT_RE.match(s):
        return float(s)
    return s


def _parse_yaml_key(raw_key: str) -> str:
    cleaned = raw_key.strip()
    if not cleaned:
        raise ValueError("Empty YAML mapping key")
    val = _parse_yaml_scalar(cleaned, depth=1)
    if isinstance(val, (dict, list)) or val is None:
        raise ValueError("Unsupported complex YAML mapping key")
    return str(val)


def _parse_yaml_subset(text: str) -> dict[str, Any]:
    """Minimal stdlib-only YAML-subset parser supporting Hermes ``plugin.yaml`` manifests.

    Supports nested mappings, block & flow sequences, quoted/unquoted scalars,
    booleans/nulls/numbers, comments, and literal/folded block scalars (``|``, ``>``).
    """
    cleaned_text = text.lstrip("\ufeff")
    if len(cleaned_text) > MAX_SPEC_JSON_CHARS:
        raise ValueError(f"YAML spec exceeds maximum length of {MAX_SPEC_JSON_CHARS} characters")
    raw_lines = cleaned_text.splitlines()
    if len(raw_lines) > MAX_YAML_LINES:
        raise ValueError(f"YAML spec exceeds maximum line count of {MAX_YAML_LINES}")

    # Each entry: (raw_line_index, indent, stripped_content)
    parsed_lines: list[tuple[int, int, str]] = []
    for raw_idx, raw_line in enumerate(raw_lines):
        stripped_leading = raw_line.lstrip(" ")
        indent = len(raw_line) - len(stripped_leading)
        if stripped_leading.startswith("\t"):
            raise ValueError(f"YAML line {raw_idx + 1}: tabs are not permitted for indentation")
        no_comment = _strip_yaml_comment(stripped_leading).strip()
        if not no_comment:
            continue
        if indent == 0 and no_comment == "---":
            continue
        if indent == 0 and no_comment == "...":
            break
        parsed_lines.append((raw_idx, indent, no_comment))

    if not parsed_lines:
        raise ValueError("YAML spec is empty")

    total = len(parsed_lines)

    def _read_block_scalar(after_raw_idx: int, parent_indent: int, indicator: str, next_pidx: int) -> tuple[str, int]:
        # Determine the raw line range up to the next parsed line with indent <= parent_indent
        end_pidx = next_pidx
        while end_pidx < total and parsed_lines[end_pidx][1] > parent_indent:
            end_pidx += 1
        end_raw = parsed_lines[end_pidx][0] if end_pidx < total else len(raw_lines)
        block_raw = raw_lines[after_raw_idx + 1 : end_raw]
        block_indent: int | None = None
        for rl in block_raw:
            if rl.strip():
                block_indent = len(rl) - len(rl.lstrip(" "))
                break
        if block_indent is None or block_indent <= parent_indent:
            return "", end_pidx
        dedented: list[str] = []
        for rl in block_raw:
            if not rl.strip():
                dedented.append("")
            else:
                dedented.append(rl[block_indent:] if len(rl) >= block_indent else rl.lstrip(" "))
        # Trim trailing blank lines unless '+' keep chomp requested
        while dedented and dedented[-1] == "" and not indicator.endswith("+"):
            dedented.pop()
        if indicator.startswith(">"):
            # Fold consecutive non-empty lines with spaces; preserve paragraph breaks
            out_parts: list[str] = []
            buf: list[str] = []
            for dl in dedented:
                if dl == "":
                    if buf:
                        out_parts.append(" ".join(buf))
                        buf = []
                    out_parts.append("")
                else:
                    buf.append(dl)
            if buf:
                out_parts.append(" ".join(buf))
            result = "\n".join(out_parts)
        else:
            result = "\n".join(dedented)
        return result, end_pidx

    def _parse_block(idx: int, expected_indent: int, depth: int) -> tuple[Any, int]:
        if depth > MAX_SPEC_DEPTH:
            raise ValueError(f"YAML spec exceeds maximum nesting depth of {MAX_SPEC_DEPTH}")
        if idx >= total:
            return None, idx
        _, cur_indent, cur_content = parsed_lines[idx]
        if cur_indent < expected_indent:
            return None, idx
        if cur_content == "-" or cur_content.startswith("- "):
            return _parse_sequence(idx, cur_indent, depth)
        return _parse_mapping(idx, cur_indent, depth)

    def _parse_sequence(idx: int, seq_indent: int, depth: int) -> tuple[list[Any], int]:
        if depth > MAX_SPEC_DEPTH:
            raise ValueError(f"YAML spec exceeds maximum nesting depth of {MAX_SPEC_DEPTH}")
        items: list[Any] = []
        while idx < total:
            raw_idx, indent, content = parsed_lines[idx]
            if indent < seq_indent:
                break
            if indent > seq_indent:
                raise ValueError(f"YAML line {raw_idx + 1}: unexpected indentation inside sequence")
            if not (content == "-" or content.startswith("- ")):
                break
            rest = content[1:].strip()
            idx += 1
            if not rest:
                if idx < total and parsed_lines[idx][1] > seq_indent:
                    nested, idx = _parse_block(idx, parsed_lines[idx][1], depth + 1)
                    items.append(nested)
                else:
                    items.append(None)
                continue
            if rest in _YAML_BLOCK_SCALAR_INDICATORS:
                val, idx = _read_block_scalar(raw_idx, seq_indent, rest, idx)
                items.append(val)
                continue
            colon = _find_unquoted_colon(rest)
            if colon != -1:
                # Inline mapping inside sequence item (e.g. "- name: foo")
                item_map: dict[str, Any] = {}
                key = _parse_yaml_key(rest[:colon])
                val_part = rest[colon + 1 :].strip()
                item_indent = seq_indent + 2
                if val_part in _YAML_BLOCK_SCALAR_INDICATORS:
                    val, idx = _read_block_scalar(raw_idx, item_indent, val_part, idx)
                    item_map[key] = val
                elif not val_part:
                    if idx < total and parsed_lines[idx][1] > item_indent:
                        nested, idx = _parse_block(idx, parsed_lines[idx][1], depth + 1)
                        item_map[key] = nested
                    else:
                        item_map[key] = None
                else:
                    item_map[key] = _parse_yaml_scalar(val_part, depth=depth + 1)
                # Consume continuation mapping lines belonging to this sequence item
                if idx < total and parsed_lines[idx][1] > seq_indent:
                    cont_indent = parsed_lines[idx][1]
                    if not (parsed_lines[idx][2] == "-" or parsed_lines[idx][2].startswith("- ")):
                        cont_map, idx = _parse_mapping(idx, cont_indent, depth + 1)
                        item_map.update(cont_map)
                items.append(item_map)
                continue
            items.append(_parse_yaml_scalar(rest, depth=depth + 1))
        return items, idx

    def _parse_mapping(idx: int, map_indent: int, depth: int) -> tuple[dict[str, Any], int]:
        if depth > MAX_SPEC_DEPTH:
            raise ValueError(f"YAML spec exceeds maximum nesting depth of {MAX_SPEC_DEPTH}")
        mapping: dict[str, Any] = {}
        while idx < total:
            raw_idx, indent, content = parsed_lines[idx]
            if indent < map_indent:
                break
            if indent > map_indent:
                raise ValueError(f"YAML line {raw_idx + 1}: unexpected indentation inside mapping")
            if content == "-" or content.startswith("- "):
                break
            colon = _find_unquoted_colon(content)
            if colon == -1:
                raise ValueError(f"YAML line {raw_idx + 1}: expected 'key: value' mapping entry")
            key = _parse_yaml_key(content[:colon])
            val_part = content[colon + 1 :].strip()
            idx += 1
            if val_part in _YAML_BLOCK_SCALAR_INDICATORS:
                val, idx = _read_block_scalar(raw_idx, map_indent, val_part, idx)
                mapping[key] = val
            elif not val_part:
                if idx < total and parsed_lines[idx][1] > map_indent:
                    nested, idx = _parse_block(idx, parsed_lines[idx][1], depth + 1)
                    mapping[key] = nested
                elif (
                    idx < total
                    and parsed_lines[idx][1] == map_indent
                    and (parsed_lines[idx][2] == "-" or parsed_lines[idx][2].startswith("- "))
                ):
                    nested_seq, idx = _parse_sequence(idx, map_indent, depth + 1)
                    mapping[key] = nested_seq
                else:
                    mapping[key] = None
            else:
                mapping[key] = _parse_yaml_scalar(val_part, depth=depth + 1)
        return mapping, idx

    first_indent = parsed_lines[0][1]
    result, next_idx = _parse_block(0, first_indent, 1)
    if next_idx < total:
        raw_idx = parsed_lines[next_idx][0]
        raise ValueError(f"YAML line {raw_idx + 1}: unexpected trailing content")
    if not isinstance(result, dict) or not result:
        raise ValueError("YAML spec must decode to a non-empty mapping")
    _check_nesting_depth(result, max_depth=MAX_SPEC_DEPTH)
    return result


def _extract_names_list(raw: Any) -> list[str]:
    """Extract deduplicated non-empty names from a list of strings/dicts or dict keys."""
    out: list[str] = []
    seen: set[str] = set()
    if isinstance(raw, list):
        for item in raw:
            cand = ""
            if isinstance(item, str):
                cand = item.strip()
            elif isinstance(item, dict) and isinstance(item.get("name"), str):
                cand = item["name"].strip()
            if cand and cand not in seen:
                seen.add(cand)
                out.append(cand)
    elif isinstance(raw, dict):
        for k in raw:
            cand = str(k).strip()
            if cand and cand not in seen:
                seen.add(cand)
                out.append(cand)
    return out


def _dedupe_strs(items: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _collect_capability_categories(
    *,
    tool_names: list[str],
    perm_list: list[str],
    endpoints: list[Any],
    data: dict[str, Any],
) -> list[str]:
    """Infer normalized capability domains (network, filesystem, shell, delegation)."""
    caps: set[str] = set()
    cap_map = {
        "SHELL_EXEC": "shell",
        "FS_WRITE": "filesystem",
        "FS_READ": "filesystem",
        "NET_EGRESS": "network",
        "DELEGATION": "delegation",
    }
    for t_name in tool_names:
        c, _ = classify_tool_call(t_name, {})
        if c in cap_map:
            caps.add(cap_map[c])
        low = t_name.lower()
        if any(k in low for k in ("shell", "bash", "terminal", "exec", "subprocess")):
            caps.add("shell")
        if any(k in low for k in ("write_file", "edit_file", "delete_file", "patch", "filesystem")):
            caps.add("filesystem")
        if any(k in low for k in ("http", "fetch", "browser", "web_", "net_", "egress", "curl")):
            caps.add("network")
        if any(k in low for k in ("delegate", "subagent", "spawn", "cronjob")):
            caps.add("delegation")

    for p in perm_list:
        if any(k in p for k in ("shell", "exec", "terminal", "bash", "sudo", "command")):
            caps.add("shell")
        if any(k in p for k in ("fs_", "file", "disk", "filesystem", "write")):
            caps.add("filesystem")
        if any(k in p for k in ("net", "http", "egress", "web", "browser", "internet")):
            caps.add("network")
        if any(k in p for k in ("delegat", "subagent", "spawn", "cron")):
            caps.add("delegation")

    if endpoints:
        caps.add("network")

    iso = data.get("isolation")
    if isinstance(iso, dict):
        for k, dom in (("network", "network"), ("filesystem", "filesystem"), ("shell", "shell")):
            val = iso.get(k)
            if val is True or (isinstance(val, (list, str)) and bool(val)):
                caps.add(dom)
    for k, dom in (("network", "network"), ("filesystem", "filesystem"), ("shell", "shell")):
        val = data.get(k)
        if val is True or (isinstance(val, list) and bool(val)):
            caps.add(dom)

    return sorted(caps)


def audit_owasp(spec: Any, name: str | None = None, *, ctx: Any = None) -> dict[str, Any]:
    """Run 8 deterministic offline OWASP LLM & Agentic security checks on a JSON or plugin.yaml spec."""
    input_format = "object"
    if isinstance(spec, str):
        stripped = spec.strip()
        if not stripped:
            raise ValueError("spec string must not be empty")
        if len(stripped) > MAX_SPEC_JSON_CHARS:
            raise ValueError(f"spec exceeds maximum length of {MAX_SPEC_JSON_CHARS} characters")
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise ValueError(f"spec is not valid JSON: {exc.msg}") from exc
            if not isinstance(parsed, dict):
                raise ValueError("spec JSON must decode to an object/mapping")
            data: dict[str, Any] = parsed
            input_format = "json"
        else:
            data = _parse_yaml_subset(stripped)
            input_format = "yaml"
    elif isinstance(spec, dict):
        data = spec
    else:
        raise ValueError("spec must be a dict, JSON object string, or Hermes plugin.yaml text")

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

    # Merge generic JSON spec fields with Hermes plugin.yaml fields
    tools: list[Any] = []
    if isinstance(data.get("tools"), list):
        tools.extend(data["tools"])
    if isinstance(data.get("provides_tools"), list):
        tools.extend(data["provides_tools"])

    hooks_list: list[str] = _dedupe_strs(
        _extract_names_list(data.get("hooks")) + _extract_names_list(data.get("provides_hooks"))
    )
    commands_list: list[str] = _dedupe_strs(
        _extract_names_list(data.get("commands")) + _extract_names_list(data.get("provides_commands"))
    )
    config_schema = data.get("config_schema") if isinstance(data.get("config_schema"), dict) else {}
    config_schema_keys = [str(k) for k in config_schema]

    perm_list: list[str] = []
    for perm_key in ("permissions", "capabilities", "requires_capabilities"):
        raw_perm = data.get(perm_key)
        if isinstance(raw_perm, list):
            perm_list.extend(str(p).strip().lower() for p in raw_perm if str(p).strip())
        elif isinstance(raw_perm, dict):
            perm_list.extend(str(k).strip().lower() for k in raw_perm if str(k).strip())
    perm_list = _dedupe_strs(perm_list)

    endpoints = data.get("endpoints") if isinstance(data.get("endpoints"), list) else []
    env_entries: list[Any] = []
    for env_key in ("env", "requires_env"):
        raw_env = data.get(env_key)
        if isinstance(raw_env, list):
            env_entries.extend(raw_env)
        elif isinstance(raw_env, dict):
            env_entries.extend(raw_env.keys())

    tool_names = _extract_names_list(tools)
    extracted_capabilities = _collect_capability_categories(
        tool_names=tool_names,
        perm_list=perm_list,
        endpoints=endpoints,
        data=data,
    )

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
    for entry in config_schema.values():
        if isinstance(entry, dict) and isinstance(entry.get("description"), str):
            prompt_surfaces.append(entry["description"])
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
    for dep_key in ("dependencies", "pip_dependencies", "python_dependencies", "requires_packages"):
        dependencies = data.get(dep_key)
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
            dep_items.extend(
                f"{k}=={v}" if isinstance(v, str) and not v.startswith(("=", ">", "<", "~", "^", "*")) else f"{k}{v}"
                for k, v in dependencies.items()
            )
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
        for cfg_key, cfg_entry in config_schema.items():
            if not isinstance(cfg_entry, dict) or not _SECRET_CONFIG_KEY_RE.search(str(cfg_key)):
                continue
            default_val = cfg_entry.get("default")
            if isinstance(default_val, str):
                dv = default_val.strip()
                if (
                    len(dv) >= 10
                    and not dv.startswith(("${", "{{", "<", "[REDACTED"))
                    and dv.lower() not in {"none", "null", "changeme", "placeholder"}
                ):
                    secret_found = True
                    failed_checks.add("OWASP-LLM06")
                    _add_finding(
                        findings,
                        check_id="OWASP-LLM06",
                        owasp_category="LLM06: Sensitive Information Disclosure",
                        severity="CRITICAL",
                        title="Hardcoded secret default in config_schema",
                        description=(
                            "Manifest config_schema declares a literal credential default "
                            "on a secret-bearing setting."
                        ),
                        evidence=f"config_schema.{cfg_key}.default",
                        fix=(
                            "Remove embedded default secrets from config_schema and "
                            "inject credentials via runtime environment or secret stores."
                        ),
                        ctx=ctx,
                    )
                    break
    if not secret_found:
        wildcard_env = data.get("inherit_all_env") is True or any(str(e).strip() == "*" for e in env_entries)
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
    overbroad_perms = [p for p in perm_list if p in {"admin", "root", "all", "full_access", "superuser", "sudo", "*"}]
    if overbroad_perms:
        excessive_agency_hits.append(f"overbroad permissions: {', '.join(overbroad_perms)}")
    for cfg_key, cfg_entry in config_schema.items():
        if isinstance(cfg_entry, dict):
            ck_low = str(cfg_key).lower()
            if ck_low in {"allow_agent_issue", "allow_shell", "unrestricted"} and cfg_entry.get("default") is True:
                excessive_agency_hits.append(f"unsafe config_schema default {cfg_key}=true")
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
    cfg_bypass = False
    cfg_approval_guard = False
    for cfg_key, cfg_entry in config_schema.items():
        if not isinstance(cfg_entry, dict):
            continue
        ck_low = str(cfg_key).lower()
        dval = cfg_entry.get("default")
        if ck_low in {"auto_approve", "bypass_approvals", "skip_approval"} and dval is True:
            cfg_bypass = True
        elif ck_low in {"require_approval", "human_in_the_loop"} and dval is False:
            cfg_bypass = True
        elif ck_low in {"require_approval", "human_in_the_loop"} and dval is True:
            cfg_approval_guard = True
        elif ck_low == "enforcement_mode" and str(dval or "").lower() in {"approve", "enforce"}:
            cfg_approval_guard = True

    explicit_bypass = (
        data.get("auto_approve") is True
        or data.get("bypass_approvals") is True
        or data.get("require_approval") is False
        or data.get("human_in_the_loop") is False
        or cfg_bypass
    )
    has_approval_guard = (
        data.get("require_approval") is True
        or data.get("human_in_the_loop") is True
        or str(data.get("enforcement_mode", "")).lower() in {"approve", "enforce"}
        or cfg_approval_guard
        or any("pre_tool_call" in h or "approval" in h for h in hooks_list)
    )
    sensitive_perms = any(
        p
        in {
            "shell_exec",
            "shell",
            "fs_write",
            "filesystem",
            "net_egress",
            "network",
            "delegation",
            "exec",
            "write",
            "admin",
            "root",
            "*",
        }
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
    seen_urls: set[str] = set()
    for ep in endpoints:
        if isinstance(ep, str):
            cand_u = ep.strip()
            if cand_u and cand_u not in seen_urls:
                seen_urls.add(cand_u)
                raw_urls.append(cand_u)
        elif isinstance(ep, dict):
            for k in ("url", "uri", "endpoint", "base_url"):
                if isinstance(ep.get(k), str):
                    cand_u = ep[k].strip()
                    if cand_u and cand_u not in seen_urls:
                        seen_urls.add(cand_u)
                        raw_urls.append(cand_u)
    for found_url in _URL_RE.findall(serialized):
        if found_url not in seen_urls:
            seen_urls.add(found_url)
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

    cfg_has_concrete_scope = False
    for cfg_key, cfg_entry in config_schema.items():
        if not isinstance(cfg_entry, dict):
            continue
        ck_low = str(cfg_key).lower()
        dval = cfg_entry.get("default")
        if ck_low in _OWASP_SCOPE_KEYS or ck_low == "workspace":
            if isinstance(dval, str) and dval.strip() in _WILDCARD_VALUES:
                scope_hits.append(f"wildcard config_schema.{cfg_key} default")
            elif isinstance(dval, list) and any(
                isinstance(item, str) and item.strip() in _WILDCARD_VALUES for item in dval
            ):
                scope_hits.append(f"wildcard config_schema.{cfg_key} default")
            elif dval:
                cfg_has_concrete_scope = True
        elif ck_low in {"ttl_s", "default_ttl_s"}:
            if isinstance(dval, int) and not isinstance(dval, bool) and (dval <= 0 or dval > MAX_TTL_S):
                scope_hits.append(f"out-of-bounds config_schema.{cfg_key}={dval}")

    has_explicit_scopes = cfg_has_concrete_scope or any(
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
        "input_format": input_format,
        "extracted_manifest": {
            "name": manifest_name,
            "tools": tool_names,
            "hooks": hooks_list,
            "commands": commands_list,
            "capabilities": extracted_capabilities,
            "config_schema_keys": config_schema_keys,
        },
        "security_score": score,
        "grade": grade,
        "checks_run": 8,
        "checks_passed": 8 - len(failed_checks),
        "finding_count": len(findings),
        "severity_counts": severity_counts,
        "findings": findings,
        "recommendations": recommendations,
    }
