#!/usr/bin/env python3
"""Host-brokered GitHub RPC outside #148 bwrap (`github.repo_metadata`, `github.issue_batch`).

Security invariants:
  - Runs strictly in the privileged host daemon outside `KernelSandboxRunner`; `.config/gh`
    remains masked inside `bwrap --unshare-net` for all `cli.exec_scoped` workers.
  - `github.repo_metadata`: Phase-0 READ_ONLY (0 approvals), IPv4 TLS keep-alive to `api.github.com`.
  - `github.issue_batch`: Phase-2 lease-gated mutation (`MAX_APPROVALS = 1`); requires valid signed
    `CampaignApprovalLease` pinning `allowed_repos` and operation count cap, else fails closed with
    `403 UNLEASED_MUTATION_FORBIDDEN`.
  - Hard capability denylist (`403 GITHUB_OPERATION_FORBIDDEN`): forbids `/git/*`, `/contents/*`,
    `/merges`, `/pulls/*/merge`, `/actions/*`, `/hooks/*`, `/keys/*`, `/deployments*`, `/releases*`,
    `/secrets*`, `/branches*`, URL-encoded variants, and cross-repo GraphQL node IDs.
  - Pre-PATCH body backup + 0600 atomic JSONL audit receipt (written even on partial failure) via
    `core/safe_fs.py`; raw token is never logged, returned, or forwarded into child processes.
"""

from __future__ import annotations

from datetime import datetime, timezone
import fnmatch
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import threading
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import unquote

from core.learning_engine import scrub_sensitive_telemetry
from core.safe_fs import atomic_write_regular_file, read_regular_file, validate_safe_filename

GITHUB_REPO_NOT_ALLOWLISTED = "GITHUB_REPO_NOT_ALLOWLISTED"
GITHUB_OPERATION_FORBIDDEN = "GITHUB_OPERATION_FORBIDDEN"
GITHUB_REPO_NOT_WRITABLE = "GITHUB_REPO_NOT_WRITABLE"
UNLEASED_MUTATION_FORBIDDEN = "UNLEASED_MUTATION_FORBIDDEN"
GITHUB_BODY_TOO_LARGE = "GITHUB_BODY_TOO_LARGE"
GITHUB_BROKER_INVALID_ARG = "GITHUB_BROKER_INVALID_ARG"

DEFAULT_ALLOWED_GITHUB_TARGETS: tuple[str, ...] = (
    "AutomatestHQ/*",
    "ShaftHQ/*",
    "MohabMohie/chaos-hub",
    "MohabMohie/automatest-website",
)
MAX_ISSUE_BODY_CHARS = 65_536
MAX_BATCH_OPERATIONS = 50
_MAX_RECEIPT_FILE_BYTES = 4 * 1024 * 1024
_OWNER_SLUG_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_ALLOWED_BATCH_OPS: frozenset[str] = frozenset({
    "create_issue",
    "update_issue",
    "set_labels",
    "graphql_issue_op",
})
_GRAPHQL_MUTATION_SCHEMAS: dict[str, dict[str, Any]] = {
    "updateIssue": {
        "allowed_keys": frozenset({"id", "issueTypeId"}),
        "id_keys": ("id",),
        "peer_id_keys": (),
        "query": "mutation($id:ID!,$issueTypeId:ID){updateIssue(input:{id:$id,issueTypeId:$issueTypeId}){issue{id}}}",
    },
    "addBlockedBy": {
        "allowed_keys": frozenset({"issueId", "blockingIssueId"}),
        "id_keys": ("issueId", "blockingIssueId"),
        "peer_id_keys": ("blockingIssueId",),
        "query": "mutation($issueId:ID!,$blockingIssueId:ID!){addBlockedBy(input:{issueId:$issueId,blockingIssueId:$blockingIssueId}){issue{id}}}",
    },
    "addSubIssue": {
        "allowed_keys": frozenset({"issueId", "subIssueId"}),
        "id_keys": ("issueId", "subIssueId"),
        "peer_id_keys": (),
        "query": "mutation($issueId:ID!,$subIssueId:ID!){addSubIssue(input:{issueId:$issueId,subIssueId:$subIssueId}){issue{id}}}",
    },
}
_NODE_OWNER_QUERY = (
    "query($id:ID!){node(id:$id){... on Issue{repository{nameWithOwner isArchived isFork}}}}"
)
_NODE_BATCH_OWNER_QUERY = (
    "query($ids:[ID!]!){nodes(ids:$ids){... on Issue{id repository{nameWithOwner isArchived isFork}}}}"
)
_MAX_GRAPHQL_NODES_PER_QUERY = 100
_FORBIDDEN_PATH_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"/git(?:/|$)", re.IGNORECASE),
    re.compile(r"/contents(?:/|$)", re.IGNORECASE),
    re.compile(r"/merges(?:/|$)", re.IGNORECASE),
    re.compile(r"/pulls/[^/]+/merge(?:/|$)", re.IGNORECASE),
    re.compile(r"/actions(?:/|$)", re.IGNORECASE),
    re.compile(r"/hooks(?:/|$)", re.IGNORECASE),
    re.compile(r"/keys(?:/|$)", re.IGNORECASE),
    re.compile(r"/deployments(?:/|$)", re.IGNORECASE),
    re.compile(r"/releases(?:/|$)", re.IGNORECASE),
    re.compile(r"/secrets(?:/|$)", re.IGNORECASE),
    re.compile(r"/branches(?:/|$)", re.IGNORECASE),
)


class GitHubBrokerError(PermissionError):
    """Fail-closed GitHub host broker error carrying HTTP-aligned status code."""

    def __init__(self, code: str, detail: str = "", *, status_code: int = 403) -> None:
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.status_code = status_code


class _IPv4HTTPSConnection(http.client.HTTPSConnection):
    """Persistent IPv4-only TLS keep-alive HTTPSConnection to api.github.com."""

    def connect(self) -> None:
        infos = socket.getaddrinfo(self.host, self.port, family=socket.AF_INET, type=socket.SOCK_STREAM)
        if not infos:
            raise OSError(f"No IPv4 address resolved for {self.host}")
        last_err: OSError | None = None
        sock: socket.socket | None = None
        for af, socktype, proto, _canon, sa in infos:
            cand: socket.socket | None = None
            try:
                cand = socket.socket(af, socktype, proto)
                if self.timeout is not None:
                    cand.settimeout(self.timeout)
                cand.connect(sa)
                sock = cand
                break
            except OSError as exc:
                last_err = exc
                if cand is not None:
                    cand.close()
        if sock is None:
            raise last_err or OSError(f"IPv4 connect failed for {self.host}")
        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def validate_repo_slug(owner: str, repo: str) -> str:
    """Validate GitHub owner/repo identifiers strictly against traversal, dot-segments, or injection."""
    o = str(owner or "").strip()
    r = str(repo or "").strip()
    if (
        not _OWNER_SLUG_RE.fullmatch(o)
        or not _REPO_SLUG_RE.fullmatch(r)
        or r in (".", "..")
        or ".." in r
        or r.startswith(".")
        or r.endswith(".")
    ):
        raise GitHubBrokerError(GITHUB_BROKER_INVALID_ARG, f"Invalid repo slug: {owner!r}/{repo!r}", status_code=400)
    return f"{o}/{r}"


def is_repo_allowlisted(slug: str, allowlist: Sequence[str]) -> bool:
    norm = slug.strip().lower()
    for pat in allowlist:
        p = str(pat or "").strip().lower()
        if not p:
            continue
        if fnmatch.fnmatchcase(norm, p):
            return True
    return False


def assert_path_not_forbidden(api_path: str, *, allow_query: bool = False) -> None:
    """Reject forbidden Git/code/merge/Actions/webhook/secret API paths and multi-encoded path smuggling."""
    raw = str(api_path or "").strip()
    if not raw or not raw.startswith("/"):
        raise GitHubBrokerError(GITHUB_OPERATION_FORBIDDEN, f"API path must start with '/': {raw!r}", status_code=403)
    if "://" in raw or "\r" in raw or "\n" in raw or "\x00" in raw or "\\" in raw:
        raise GitHubBrokerError(GITHUB_OPERATION_FORBIDDEN, f"Forbidden API path syntax: {raw!r}", status_code=403)
    if "?" in raw and not allow_query:
        raise GitHubBrokerError(GITHUB_OPERATION_FORBIDDEN, f"Query smuggling forbidden in API path: {raw!r}", status_code=403)

    path_only = raw.split("?", 1)[0]
    cur_path = path_only
    cur_full = raw
    for pass_idx in range(6):
        if pass_idx > 0:
            next_path = unquote(cur_path)
            next_full = unquote(cur_full)
            if next_path == cur_path and next_full == cur_full:
                break
            cur_path = next_path
            cur_full = next_full
        if "?" in cur_path:
            raise GitHubBrokerError(GITHUB_OPERATION_FORBIDDEN, f"Encoded query smuggling forbidden in API path: {raw!r}", status_code=403)
        if "?" in cur_full and not allow_query:
            raise GitHubBrokerError(GITHUB_OPERATION_FORBIDDEN, f"Query smuggling forbidden in API path: {raw!r}", status_code=403)
        for candidate in (cur_path, cur_full):
            if "//" in candidate or "\\" in candidate or ".." in candidate or "\x00" in candidate:
                raise GitHubBrokerError(GITHUB_OPERATION_FORBIDDEN, f"Smuggled API path rejected: {raw!r}", status_code=403)
            for pat in _FORBIDDEN_PATH_PATTERNS:
                if pat.search(candidate):
                    raise GitHubBrokerError(
                        GITHUB_OPERATION_FORBIDDEN,
                        f"GitHub endpoint forbidden by host broker capability denylist: {raw}",
                        status_code=403,
                    )
    if "%" in cur_path:
        raise GitHubBrokerError(GITHUB_OPERATION_FORBIDDEN, f"Percent-encoding forbidden in API path: {raw!r}", status_code=403)


def _redact_token(obj: Any, token: str) -> Any:
    scrubbed = scrub_sensitive_telemetry(obj)
    if not token:
        return scrubbed
    if isinstance(scrubbed, str):
        return scrubbed.replace(token, "[REDACTED_GH_TOKEN]")
    if isinstance(scrubbed, list):
        return [_redact_token(item, token) for item in scrubbed]
    if isinstance(scrubbed, dict):
        return {k: _redact_token(v, token) for k, v in scrubbed.items()}
    return scrubbed


def _require_pos_int(val: Any, label: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        raise GitHubBrokerError(GITHUB_BROKER_INVALID_ARG, f"{label} must be a positive integer", status_code=400)
    return val


_TOKEN_HIT_TTL_S = 300.0
_TOKEN_MISS_TTL_S = 10.0
_REVOKED_TOKEN_TTL_S = 10.0
_MAX_CACHE_ENTRIES = 64
_MAX_REVOKED_DIGESTS = 16
_REVOKED_STORM_THRESHOLD = 3
_CACHE_KEY_ENV_VARS: tuple[str, ...] = (
    "HOME",
    "XDG_CONFIG_HOME",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "GH_CONFIG_DIR",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
)
_CacheKey = tuple[str | None, ...]


class _TokenCacheEntry:
    __slots__ = ("token", "token_until", "fail_until", "revoked_until_by_digest")

    def __init__(self) -> None:
        self.token: str = ""
        self.token_until: float = 0.0
        self.fail_until: float = 0.0
        self.revoked_until_by_digest: dict[str, float] = {}


class GitHubTokenCache:
    """Thread-safe process-scoped TTL cache for `gh auth token` (300s hit / 10s miss) keyed by env config."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self._entries: dict[_CacheKey, _TokenCacheEntry] = {}

    @staticmethod
    def current_key() -> _CacheKey:
        return tuple(os.environ.get(name) for name in _CACHE_KEY_ENV_VARS)

    @staticmethod
    def _token_digest(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    @staticmethod
    def _prune_revoked_locked(entry: _TokenCacheEntry, now: float) -> None:
        expired = [d for d, until in entry.revoked_until_by_digest.items() if until <= now]
        for d in expired:
            del entry.revoked_until_by_digest[d]

    def entry_locked(self, key: _CacheKey | None = None) -> _TokenCacheEntry:
        resolved = self.current_key() if key is None else key
        entry = self._entries.get(resolved)
        if entry is None:
            if len(self._entries) >= _MAX_CACHE_ENTRIES:
                now = time.monotonic()
                for cand in self._entries.values():
                    self._prune_revoked_locked(cand, now)

                def _evict_rank(item: tuple[_CacheKey, _TokenCacheEntry]) -> tuple[bool, bool, bool, float]:
                    e = item[1]
                    has_backoff = e.fail_until > now
                    has_revoked = bool(e.revoked_until_by_digest)
                    has_token = bool(e.token and e.token_until > now)
                    max_revoked = max(e.revoked_until_by_digest.values(), default=0.0)
                    max_expiry = max(e.token_until if has_token else 0.0, e.fail_until, max_revoked)
                    return (has_backoff, has_revoked, has_token, max_expiry)

                evict_key = min(self._entries.items(), key=_evict_rank)[0]
                del self._entries[evict_key]
            entry = _TokenCacheEntry()
            self._entries[resolved] = entry
        return entry

    def record_revoked_locked(self, entry: _TokenCacheEntry, token: str, now: float) -> None:
        if not token:
            return
        self._prune_revoked_locked(entry, now)
        digest = self._token_digest(token)
        if digest not in entry.revoked_until_by_digest and len(entry.revoked_until_by_digest) >= _MAX_REVOKED_DIGESTS:
            oldest = min(entry.revoked_until_by_digest, key=lambda d: entry.revoked_until_by_digest[d])
            del entry.revoked_until_by_digest[oldest]
        entry.revoked_until_by_digest[digest] = max(
            entry.revoked_until_by_digest.get(digest, 0.0),
            now + _REVOKED_TOKEN_TTL_S,
        )
        if len(entry.revoked_until_by_digest) >= _REVOKED_STORM_THRESHOLD:
            entry.fail_until = max(entry.fail_until, now + _TOKEN_MISS_TTL_S)

    def is_revoked_locked(self, entry: _TokenCacheEntry, token: str, now: float) -> bool:
        self._prune_revoked_locked(entry, now)
        return now < entry.revoked_until_by_digest.get(self._token_digest(token), 0.0)

    @property
    def token(self) -> str:
        with self.lock:
            entry = self._entries.get(self.current_key())
            return entry.token if entry is not None else ""

    @token.setter
    def token(self, value: str) -> None:
        with self.lock:
            self.entry_locked().token = value

    @property
    def token_until(self) -> float:
        with self.lock:
            entry = self._entries.get(self.current_key())
            return entry.token_until if entry is not None else 0.0

    @token_until.setter
    def token_until(self, value: float) -> None:
        with self.lock:
            self.entry_locked().token_until = value

    @property
    def fail_until(self) -> float:
        with self.lock:
            entry = self._entries.get(self.current_key())
            return entry.fail_until if entry is not None else 0.0

    @fail_until.setter
    def fail_until(self, value: float) -> None:
        with self.lock:
            self.entry_locked().fail_until = value

    def clear(
        self,
        expected_token: str | None = None,
        *,
        reset_backoff: bool = False,
        cache_key: _CacheKey | None = None,
    ) -> None:
        with self.lock:
            now = time.monotonic()
            if expected_token is not None:
                if not expected_token or not expected_token.strip():
                    return
                entry = self._entries.get(self.current_key() if cache_key is None else cache_key)
                if entry is None:
                    return
                if entry.token != expected_token:
                    if not entry.token and not reset_backoff:
                        self.record_revoked_locked(entry, expected_token, now)
                    return
                entry.token = ""
                entry.token_until = 0.0
                if reset_backoff:
                    entry.fail_until = 0.0
                    entry.revoked_until_by_digest.clear()
                else:
                    self.record_revoked_locked(entry, expected_token, now)
                return
            targets = (
                [self._entries[cache_key]]
                if cache_key is not None and cache_key in self._entries
                else ([] if cache_key is not None else list(self._entries.values()))
            )
            for entry in targets:
                entry.token = ""
                entry.token_until = 0.0
                if reset_backoff:
                    entry.fail_until = 0.0
                    entry.revoked_until_by_digest.clear()


class GitHubHostBroker:
    """Privileged host-side GitHub API broker keeping raw PAT completely outside bwrap."""

    def __init__(
        self,
        *,
        allowed_targets: Sequence[str] = DEFAULT_ALLOWED_GITHUB_TARGETS,
        state_dir: str | Path | None = None,
        token_resolver: Callable[[], str] | None = None,
        transport: Callable[[str, str, dict[str, Any] | None, dict[str, str]], tuple[int, Any]] | None = None,
        lease_verifier: Callable[[Mapping[str, Any]], bool] | None = None,
        token_cache: GitHubTokenCache | None = None,
        timeout_s: float = 15.0,
    ) -> None:
        self.allowed_targets = tuple(str(t).strip() for t in allowed_targets if str(t).strip())
        self.state_dir = Path(state_dir) if state_dir is not None else (Path.home() / ".chaos-control" / "github-broker")
        self._token_resolver = token_resolver
        self._transport = transport
        self._lease_verifier = lease_verifier
        self._timeout_s = float(timeout_s)
        self._conn: _IPv4HTTPSConnection | None = None
        if token_cache is not None and not isinstance(token_cache, GitHubTokenCache):
            raise TypeError("token_cache must be a GitHubTokenCache instance or None")
        self._owns_token_cache = token_cache is None
        self._token_cache = token_cache if token_cache is not None else GitHubTokenCache()

    @property
    def _token_lock(self) -> threading.Lock:
        return self._token_cache.lock

    @property
    def _cached_gh_token(self) -> str:
        return self._token_cache.token

    @_cached_gh_token.setter
    def _cached_gh_token(self, value: str) -> None:
        self._token_cache.token = value

    @property
    def _cached_gh_token_until(self) -> float:
        return self._token_cache.token_until

    @_cached_gh_token_until.setter
    def _cached_gh_token_until(self, value: float) -> None:
        self._token_cache.token_until = value

    @property
    def _cached_gh_fail_until(self) -> float:
        return self._token_cache.fail_until

    @_cached_gh_fail_until.setter
    def _cached_gh_fail_until(self, value: float) -> None:
        self._token_cache.fail_until = value

    def _clear_cached_token(
        self,
        expected_token: str | None = None,
        *,
        reset_backoff: bool = False,
        cache_key: _CacheKey | None = None,
    ) -> None:
        self._token_cache.clear(
            expected_token=expected_token,
            reset_backoff=reset_backoff,
            cache_key=cache_key,
        )

    def close(self) -> None:
        if self._owns_token_cache:
            self._clear_cached_token()
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    @staticmethod
    def _reap_subprocess(proc: subprocess.Popen[str] | None) -> None:
        if proc is None:
            return
        try:
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except OSError:
            pass
        try:
            proc.communicate(timeout=1.0)
        except Exception:
            for stream in (proc.stdout, proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
            try:
                proc.wait(timeout=0.5)
            except Exception:
                pass

    def _resolve_token(self) -> str:
        token, _cache_key = self._resolve_token_with_key()
        return token

    def _resolve_token_with_key(self) -> tuple[str, _CacheKey | None]:
        if self._token_resolver is not None:
            return str(self._token_resolver() or "").strip(), None
        env_tok = (os.environ.get("GH_TOKEN") or "").strip() or (os.environ.get("GITHUB_TOKEN") or "").strip()
        if env_tok:
            return (env_tok if re.fullmatch(r"[\x21-\x7e]{1,512}", env_tok) else ""), None
        cache_key = self._token_cache.current_key()
        with self._token_lock:
            entry = self._token_cache.entry_locked(cache_key)
            now = time.monotonic()
            if entry.token and now < entry.token_until:
                return entry.token, cache_key
            if entry.token:
                entry.token = ""
                entry.token_until = 0.0
            if now < entry.fail_until:
                return "", cache_key
            gh_bin = shutil.which("gh") or "/usr/bin/gh"
            if not gh_bin:
                entry.fail_until = now + _TOKEN_MISS_TTL_S
                return "", cache_key
            real_gh = os.path.realpath(gh_bin)
            if not os.path.isabs(real_gh) or not os.path.isfile(real_gh):
                entry.fail_until = now + _TOKEN_MISS_TTL_S
                return "", cache_key
            if sys.platform == "win32" and (
                gh_bin.lower().endswith((".cmd", ".bat")) or real_gh.lower().endswith((".cmd", ".bat"))
            ):
                entry.fail_until = now + _TOKEN_MISS_TTL_S
                return "", cache_key
            if os.name == "posix":
                try:
                    if not os.access(real_gh, os.X_OK):
                        entry.fail_until = now + _TOKEN_MISS_TTL_S
                        return "", cache_key
                    # Inspect resolved target + resolved parent + symlink parent dir (avoiding Linux symlink 0o120777 false reject).
                    b_st = os.stat(real_gh)
                    rp_st = os.stat(os.path.dirname(real_gh) or "/")
                    lp_st = os.lstat(os.path.dirname(os.path.abspath(gh_bin)) or "/")
                    if (
                        not stat.S_ISREG(b_st.st_mode)
                        or (stat.S_IMODE(b_st.st_mode) & 0o022)
                        or (stat.S_IMODE(rp_st.st_mode) & 0o022)
                        or (stat.S_IMODE(lp_st.st_mode) & 0o022)
                    ):
                        entry.fail_until = now + _TOKEN_MISS_TTL_S
                        return "", cache_key
                except OSError:
                    entry.fail_until = now + _TOKEN_MISS_TTL_S
                    return "", cache_key
            clean_env = {
                k: os.environ[k]
                for k in (
                    "PATH",
                    "HOME",
                    "XDG_CONFIG_HOME",
                    "XDG_RUNTIME_DIR",
                    "DBUS_SESSION_BUS_ADDRESS",
                    "GH_CONFIG_DIR",
                    "USERPROFILE",
                    "APPDATA",
                    "LOCALAPPDATA",
                    "SYSTEMROOT",
                    "TEMP",
                    "TMP",
                )
                if k in os.environ
            }
            for env_name, env_val in zip(_CACHE_KEY_ENV_VARS, cache_key):
                if env_val is None:
                    clean_env.pop(env_name, None)
                else:
                    clean_env[env_name] = env_val
            clean_env["GH_PROMPT_DISABLED"] = "1"
            clean_env["NO_COLOR"] = "1"
            proc: subprocess.Popen[str] | None = None
            try:
                proc = subprocess.Popen(
                    [real_gh, "auth", "token", "--hostname", "github.com"],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    errors="replace",
                    env=clean_env,
                    start_new_session=(os.name == "posix"),
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0,
                )
                stdout_str, _stderr_str = proc.communicate(timeout=3.0)
                if proc.returncode == 0 and stdout_str:
                    lines = stdout_str.strip().splitlines()
                    tok = lines[0].strip() if len(lines) == 1 else ""
                    if tok and re.fullmatch(r"[\x21-\x7e]{1,512}", tok):
                        now_done = time.monotonic()
                        if self._token_cache.is_revoked_locked(entry, tok, now_done):
                            entry.fail_until = max(entry.fail_until, now_done + _TOKEN_MISS_TTL_S)
                            return "", cache_key
                        entry.token = tok
                        entry.token_until = now_done + _TOKEN_HIT_TTL_S
                        entry.fail_until = 0.0
                        return tok, cache_key
            except Exception:
                self._reap_subprocess(proc)
            entry.fail_until = time.monotonic() + _TOKEN_MISS_TTL_S
            return "", cache_key

    def _ensure_conn(self) -> _IPv4HTTPSConnection:
        if self._conn is None:
            ctx = ssl.create_default_context()
            self._conn = _IPv4HTTPSConnection("api.github.com", 443, timeout=self._timeout_s, context=ctx)
        return self._conn

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, Any] | None = None,
        require_auth: bool = False,
        allow_query: bool = False,
    ) -> tuple[int, Any]:
        assert_path_not_forbidden(path, allow_query=allow_query)
        token, cache_key = self._resolve_token_with_key()
        if require_auth and not token:
            raise GitHubBrokerError(UNLEASED_MUTATION_FORBIDDEN, "Host GitHub token unavailable", status_code=403)
        headers: dict[str, str] = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ChaosControl-GitHubBroker/1.0",
            "Connection": "keep-alive",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if body is not None:
            headers["Content-Type"] = "application/json"

        try:
            if self._transport is not None:
                status, payload = self._transport(method, path, body, dict(headers))
                if int(status) == 401 and token and cache_key is not None:
                    self._clear_cached_token(expected_token=token, cache_key=cache_key)
                return int(status), _redact_token(payload, token)

            raw_body = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
            for attempt in range(2):
                conn = self._ensure_conn()
                try:
                    conn.request(method, path, body=raw_body, headers=headers)
                    resp = conn.getresponse()
                    if int(resp.status) == 401 and token and cache_key is not None:
                        self._clear_cached_token(expected_token=token, cache_key=cache_key)
                    raw = resp.read(2 * 1024 * 1024)
                    parsed = json.loads(raw.decode("utf-8")) if raw else {}
                    return int(resp.status), _redact_token(parsed, token)
                except (http.client.HTTPException, OSError):
                    self.close()
                    if attempt == 1:
                        raise
            raise OSError("GitHub request retry exhausted")
        except GitHubBrokerError:
            raise
        except Exception as exc:
            safe_msg = str(exc).replace(token, "[REDACTED_GH_TOKEN]") if token else str(exc)
            raise GitHubBrokerError("GITHUB_TRANSPORT_ERROR", safe_msg, status_code=502) from None

    def _assert_repo_allowed(self, owner: str, repo: str) -> str:
        slug = validate_repo_slug(owner, repo)
        if not is_repo_allowlisted(slug, self.allowed_targets):
            raise GitHubBrokerError(
                GITHUB_REPO_NOT_ALLOWLISTED,
                f"Repository {slug!r} is not in host allowed_github_targets",
                status_code=403,
            )
        return slug

    def _append_audit_receipt(self, record: dict[str, Any]) -> Path:
        if self.state_dir.is_symlink():
            raise GitHubBrokerError(GITHUB_OPERATION_FORBIDDEN, "Symlinked broker state_dir refused", status_code=403)
        receipt_path = self.state_dir / "github_broker_audit.jsonl"
        existing = read_regular_file(receipt_path, limit=_MAX_RECEIPT_FILE_BYTES)
        line = json.dumps(scrub_sensitive_telemetry(record), sort_keys=True, separators=(",", ":")) + "\n"
        encoded = (existing or b"") + line.encode("utf-8")
        if len(encoded) > _MAX_RECEIPT_FILE_BYTES:
            tail = encoded[-(_MAX_RECEIPT_FILE_BYTES // 2) :]
            nl = tail.find(b"\n")
            encoded = tail[nl + 1 :] if nl != -1 else line.encode("utf-8")
        atomic_write_regular_file(receipt_path, encoded, mode=0o600, parent_mode=0o700)
        return receipt_path

    def _write_pre_edit_backup(self, slug: str, issue_number: int, prior_issue: Any) -> Path:
        if self.state_dir.is_symlink():
            raise GitHubBrokerError(GITHUB_OPERATION_FORBIDDEN, "Symlinked broker state_dir refused", status_code=403)
        safe_slug = slug.replace("/", "__")
        fname = f"backup-{safe_slug}-issue-{int(issue_number)}-{int(time.time() * 1000)}.json"
        validate_safe_filename(fname)
        backup_path = self.state_dir / "backups" / fname
        payload = json.dumps(
            {
                "repo": slug,
                "issue_number": int(issue_number),
                "captured_at": datetime.now(timezone.utc).isoformat(),
                "issue": scrub_sensitive_telemetry(prior_issue),
            },
            indent=2,
            sort_keys=True,
        ).encode("utf-8")
        atomic_write_regular_file(backup_path, payload, mode=0o600, parent_mode=0o700)
        return backup_path

    def _prefetch_graphql_issue_repo_meta(
        self,
        operations: Sequence[Mapping[str, Any]],
        node_meta_cache: dict[str, dict[str, Any]],
    ) -> None:
        """Batch-resolve unique Issue node repository metadata once per multi-edge `issue_batch` call."""
        graphql_ops = 0
        unique_ids: list[str] = []
        seen_ids: set[str] = set()
        for op in operations:
            if not isinstance(op, Mapping) or str(op.get("op") or "").strip() != "graphql_issue_op":
                continue
            graphql_ops += 1
            mut_name = str(op.get("mutation") or "").strip()
            schema = _GRAPHQL_MUTATION_SCHEMAS.get(mut_name)
            variables = op.get("variables")
            if schema is None or not isinstance(variables, Mapping):
                continue
            for id_key in schema["id_keys"]:
                clean_id = str(variables.get(id_key) or "").strip()
                if clean_id and clean_id not in seen_ids:
                    seen_ids.add(clean_id)
                    unique_ids.append(clean_id)
        if graphql_ops < 2 or len(unique_ids) < 2:
            return
        for start in range(0, len(unique_ids), _MAX_GRAPHQL_NODES_PER_QUERY):
            chunk = unique_ids[start : start + _MAX_GRAPHQL_NODES_PER_QUERY]
            st, resp = self._request_json(
                "POST",
                "/graphql",
                body={"query": _NODE_BATCH_OWNER_QUERY, "variables": {"ids": chunk}},
                require_auth=True,
            )
            if st != 200 or not isinstance(resp, dict) or resp.get("errors"):
                return
            data = resp.get("data")
            nodes = data.get("nodes") if isinstance(data, dict) else None
            if not isinstance(nodes, list) or len(nodes) != len(chunk):
                return
            chunk_resolved: dict[str, dict[str, Any]] = {}
            for expected_id, entry in zip(chunk, nodes):
                if not isinstance(entry, dict):
                    continue
                if entry.get("id") != expected_id:
                    return
                repo_meta = entry.get("repository")
                if isinstance(repo_meta, dict):
                    chunk_resolved[expected_id] = dict(repo_meta)
            node_meta_cache.update(chunk_resolved)

    def _fetch_graphql_issue_repo_meta(
        self,
        node_id: str,
        context_slug: str,
        *,
        node_meta_cache: dict[str, dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Pre-query GraphQL issue node ownership (memoized per `issue_batch` call) and return repository metadata."""
        clean_id = str(node_id).strip()
        if node_meta_cache is not None and clean_id in node_meta_cache:
            return dict(node_meta_cache[clean_id])
        st, resp = self._request_json(
            "POST",
            "/graphql",
            body={"query": _NODE_OWNER_QUERY, "variables": {"id": clean_id}},
            require_auth=True,
        )
        if st != 200 or not isinstance(resp, dict) or resp.get("errors"):
            raise GitHubBrokerError(
                GITHUB_OPERATION_FORBIDDEN,
                f"Failed to verify GraphQL node ownership for {node_id!r} (status={st})",
                status_code=403,
            )
        node = ((resp.get("data") or {}).get("node") if isinstance(resp.get("data"), dict) else None)
        repo_meta = node.get("repository") if isinstance(node, dict) else None
        if not isinstance(repo_meta, dict):
            raise GitHubBrokerError(
                GITHUB_OPERATION_FORBIDDEN,
                f"GraphQL node {node_id!r} is not an Issue in {context_slug!r}",
                status_code=403,
            )
        snapshot = dict(repo_meta)
        if node_meta_cache is not None and clean_id:
            node_meta_cache[clean_id] = dict(snapshot)
        return snapshot

    def _assert_repo_meta_writable(self, repo_meta: Mapping[str, Any], node_id: str, actual_slug: str) -> None:
        if repo_meta.get("isArchived") is not False or repo_meta.get("isFork") is not False:
            raise GitHubBrokerError(
                GITHUB_REPO_NOT_WRITABLE,
                f"GraphQL node {node_id!r} targets archived, fork, or unverified repo {actual_slug!r}",
                status_code=403,
            )

    def _assert_graphql_node_in_repo(
        self,
        node_id: str,
        expected_slug: str,
        *,
        node_meta_cache: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        """Pre-query GraphQL issue node ownership to pin mutated nodes to expected_slug."""
        repo_meta = self._fetch_graphql_issue_repo_meta(
            node_id, expected_slug, node_meta_cache=node_meta_cache
        )
        actual_slug = str(repo_meta.get("nameWithOwner") or "").strip().lower()
        if actual_slug != expected_slug.lower():
            raise GitHubBrokerError(
                GITHUB_REPO_NOT_ALLOWLISTED,
                f"GraphQL node {node_id!r} belongs to {actual_slug!r}, expected {expected_slug!r}",
                status_code=403,
            )
        self._assert_repo_meta_writable(repo_meta, node_id, actual_slug)

    def _assert_graphql_node_allowlisted_peer(
        self,
        node_id: str,
        *,
        expected_slug: str,
        peer_patterns: Sequence[str],
        node_meta_cache: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        """Validate cross-repo peer blocker nodes against broker allowlist and immutable lease peer scope."""
        repo_meta = self._fetch_graphql_issue_repo_meta(
            node_id, expected_slug, node_meta_cache=node_meta_cache
        )
        raw_name = repo_meta.get("nameWithOwner")
        if not isinstance(raw_name, str):
            raise GitHubBrokerError(
                GITHUB_REPO_NOT_ALLOWLISTED,
                f"GraphQL peer node {node_id!r} has invalid repository nameWithOwner",
                status_code=403,
            )
        try:
            owner_part, repo_part = raw_name.split("/")
            canonical_slug = validate_repo_slug(owner_part, repo_part)
            if canonical_slug != raw_name:
                raise ValueError("slug whitespace or format mismatch")
        except (ValueError, GitHubBrokerError):
            raise GitHubBrokerError(
                GITHUB_REPO_NOT_ALLOWLISTED,
                f"GraphQL peer node {node_id!r} belongs to unallowlisted repo {raw_name.strip().lower()!r}",
                status_code=403,
            ) from None
        actual_slug = canonical_slug.lower()
        if (
            not is_repo_allowlisted(canonical_slug, self.allowed_targets)
            or not is_repo_allowlisted(canonical_slug, peer_patterns)
        ):
            raise GitHubBrokerError(
                GITHUB_REPO_NOT_ALLOWLISTED,
                f"GraphQL peer node {node_id!r} belongs to unallowlisted repo {actual_slug!r}",
                status_code=403,
            )
        self._assert_repo_meta_writable(repo_meta, node_id, actual_slug)

    def repo_metadata(
        self,
        *,
        owner: str,
        repo: str,
        include: Sequence[str] = ("repo",),
        state: str = "open",
        per_page: int = 30,
        issue_number: int | None = None,
    ) -> dict[str, Any]:
        """Phase-0 READ_ONLY GitHub metadata lookup (0 approvals)."""
        slug = self._assert_repo_allowed(owner, repo)
        if isinstance(per_page, bool) or not isinstance(per_page, int):
            raise GitHubBrokerError(GITHUB_BROKER_INVALID_ARG, "per_page must be an int", status_code=400)
        if isinstance(include, (str, bytes)) or not isinstance(include, (list, tuple)):
            raise GitHubBrokerError(GITHUB_BROKER_INVALID_ARG, "include must be a list/tuple of section names", status_code=400)
        valid_states = {"open", "closed", "all"}
        clean_state = state if state in valid_states else "open"
        clean_per_page = max(1, min(100, per_page))
        sections = tuple(str(s) for s in include) if include else ("repo",)
        out: dict[str, Any] = {"ok": True, "repo": slug, "phase0_readonly": True, "data": {}, "max_approvals": 1}

        for section in sections:
            if section == "repo":
                st, data = self._request_json("GET", f"/repos/{slug}")
                out["data"]["repo"] = {"status": st, "body": data}
            elif section == "issues":
                st, data = self._request_json(
                    "GET", f"/repos/{slug}/issues?state={clean_state}&per_page={clean_per_page}", allow_query=True
                )
                out["data"]["issues"] = {"status": st, "body": data}
            elif section == "pulls":
                st, data = self._request_json(
                    "GET", f"/repos/{slug}/pulls?state={clean_state}&per_page={clean_per_page}", allow_query=True
                )
                out["data"]["pulls"] = {"status": st, "body": data}
            elif section == "labels":
                st, data = self._request_json(
                    "GET", f"/repos/{slug}/labels?per_page={clean_per_page}", allow_query=True
                )
                out["data"]["labels"] = {"status": st, "body": data}
            elif section in ("issue_types", "blocked_by"):
                o_slug, r_slug = slug.split("/", 1)
                if section == "issue_types":
                    gql = {
                        "query": "query($owner:String!,$name:String!){repository(owner:$owner,name:$name){issueTypes(first:50){nodes{id name}}}}",
                        "variables": {"owner": o_slug, "name": r_slug},
                    }
                else:
                    num = _require_pos_int(issue_number, "issue_number")
                    gql = {
                        "query": "query($owner:String!,$name:String!,$num:Int!){repository(owner:$owner,name:$name){issue(number:$num){blockedBy(first:50){totalCount nodes{id number title repository{nameWithOwner}}}}}}",
                        "variables": {"owner": o_slug, "name": r_slug, "num": num},
                    }
                st, data = self._request_json("POST", "/graphql", body=gql)
                out["data"][section] = {"status": st, "body": data}
            else:
                raise GitHubBrokerError(GITHUB_OPERATION_FORBIDDEN, f"Unsupported metadata section: {section!r}", status_code=403)
        return out

    def _verify_mutation_lease(
        self,
        slug: str,
        operations: Sequence[Mapping[str, Any]],
        lease: Mapping[str, Any] | None,
    ) -> tuple[str, ...]:
        if not isinstance(lease, Mapping):
            raise GitHubBrokerError(UNLEASED_MUTATION_FORBIDDEN, "Signed CampaignApprovalLease required", status_code=403)
        if not lease.get("signature_b64") and not lease.get("sig"):
            raise GitHubBrokerError(UNLEASED_MUTATION_FORBIDDEN, "CampaignApprovalLease missing ECDSA P-256 signature", status_code=403)
        raw_budget = lease.get("max_approval_budget", 1)
        if isinstance(raw_budget, bool) or not isinstance(raw_budget, int) or raw_budget != 1:
            raise GitHubBrokerError(UNLEASED_MUTATION_FORBIDDEN, "Lease must enforce MAX_APPROVALS = 1", status_code=403)
        expires_at_ms = lease.get("expires_at_ms")
        if expires_at_ms is None or isinstance(expires_at_ms, bool) or not isinstance(expires_at_ms, int) or expires_at_ms < int(time.time() * 1000):
            raise GitHubBrokerError(UNLEASED_MUTATION_FORBIDDEN, "CampaignApprovalLease missing or expired", status_code=403)
        lease_repos = lease.get("allowed_repos")
        if not isinstance(lease_repos, (list, tuple)):
            raise GitHubBrokerError(
                UNLEASED_MUTATION_FORBIDDEN,
                f"Repository {slug!r} not pinned in CampaignApprovalLease.allowed_repos",
                status_code=403,
            )
        allowed_repos_tuple = tuple(lease_repos)
        if not is_repo_allowlisted(slug, [str(x) for x in allowed_repos_tuple]):
            raise GitHubBrokerError(
                UNLEASED_MUTATION_FORBIDDEN,
                f"Repository {slug!r} not pinned in CampaignApprovalLease.allowed_repos",
                status_code=403,
            )
        had_peer_key = "allowed_peer_repos" in lease
        if had_peer_key:
            raw_peer_repos = lease.get("allowed_peer_repos")
            if not isinstance(raw_peer_repos, (list, tuple)):
                raise GitHubBrokerError(
                    UNLEASED_MUTATION_FORBIDDEN,
                    "CampaignApprovalLease.allowed_peer_repos must be a non-empty list of repo patterns",
                    status_code=403,
                )
            peer_tuple = tuple(raw_peer_repos)
            if not peer_tuple or not all(isinstance(x, str) and x.strip() for x in peer_tuple):
                raise GitHubBrokerError(
                    UNLEASED_MUTATION_FORBIDDEN,
                    "CampaignApprovalLease.allowed_peer_repos must be a non-empty list of repo patterns",
                    status_code=403,
                )
            peer_patterns: tuple[str, ...] = tuple(x.strip() for x in peer_tuple)
        else:
            peer_patterns = (slug,)
        raw_max_ops = lease.get("max_operations", MAX_BATCH_OPERATIONS)
        if isinstance(raw_max_ops, bool) or not isinstance(raw_max_ops, int) or raw_max_ops <= 0:
            raise GitHubBrokerError(UNLEASED_MUTATION_FORBIDDEN, "Invalid lease max_operations", status_code=403)
        if len(operations) > raw_max_ops or len(operations) > MAX_BATCH_OPERATIONS:
            raise GitHubBrokerError(
                UNLEASED_MUTATION_FORBIDDEN,
                f"Operation count {len(operations)} exceeds lease cap {min(raw_max_ops, MAX_BATCH_OPERATIONS)}",
                status_code=403,
            )
        if self._lease_verifier is None:
            raise GitHubBrokerError(
                UNLEASED_MUTATION_FORBIDDEN,
                "Host broker requires configured ECDSA P-256 lease_verifier for github.issue_batch",
                status_code=403,
            )
        if not self._lease_verifier(lease):
            raise GitHubBrokerError(UNLEASED_MUTATION_FORBIDDEN, "CampaignApprovalLease signature invalid", status_code=403)
        post_repos = lease.get("allowed_repos")
        if not isinstance(post_repos, (list, tuple)) or tuple(post_repos) != allowed_repos_tuple:
            raise GitHubBrokerError(
                UNLEASED_MUTATION_FORBIDDEN,
                "CampaignApprovalLease.allowed_repos mutated during verification",
                status_code=403,
            )
        if ("allowed_peer_repos" in lease) != had_peer_key:
            raise GitHubBrokerError(
                UNLEASED_MUTATION_FORBIDDEN,
                "CampaignApprovalLease.allowed_peer_repos mutated during verification",
                status_code=403,
            )
        if had_peer_key:
            post_peers = lease.get("allowed_peer_repos")
            if not isinstance(post_peers, (list, tuple)) or tuple(
                x.strip() if isinstance(x, str) else x for x in post_peers
            ) != peer_patterns:
                raise GitHubBrokerError(
                    UNLEASED_MUTATION_FORBIDDEN,
                    "CampaignApprovalLease.allowed_peer_repos mutated during verification",
                    status_code=403,
                )
        return peer_patterns

    def _validate_operations_upfront(self, operations: Sequence[Mapping[str, Any]]) -> None:
        for idx, op in enumerate(operations):
            if not isinstance(op, Mapping):
                raise GitHubBrokerError(GITHUB_BROKER_INVALID_ARG, f"operations[{idx}] must be a dict", status_code=400)
            if "path" in op:
                assert_path_not_forbidden(str(op["path"]))
                raise GitHubBrokerError(
                    GITHUB_OPERATION_FORBIDDEN,
                    f"Arbitrary raw path forbidden in github.issue_batch (index {idx})",
                    status_code=403,
                )
            op_type = str(op.get("op") or "").strip()
            if op_type not in _ALLOWED_BATCH_OPS:
                raise GitHubBrokerError(
                    GITHUB_OPERATION_FORBIDDEN,
                    f"Operation {op_type!r} forbidden (index {idx})",
                    status_code=403,
                )
            if op_type == "create_issue":
                title = op.get("title")
                if not isinstance(title, str) or not title.strip():
                    raise GitHubBrokerError(GITHUB_BROKER_INVALID_ARG, f"create_issue missing title (index {idx})", status_code=400)
                if "labels" in op and op["labels"] is not None:
                    if not isinstance(op["labels"], list) or not all(isinstance(x, str) and x.strip() for x in op["labels"]):
                        raise GitHubBrokerError(GITHUB_BROKER_INVALID_ARG, f"create_issue invalid labels (index {idx})", status_code=400)
            if op_type in ("create_issue", "update_issue"):
                body_text = op.get("body")
                if body_text is not None and (not isinstance(body_text, str) or len(body_text) > MAX_ISSUE_BODY_CHARS):
                    raise GitHubBrokerError(
                        GITHUB_BODY_TOO_LARGE,
                        f"Issue body invalid or exceeds {MAX_ISSUE_BODY_CHARS} chars at index {idx}",
                        status_code=400,
                    )
            if op_type == "update_issue":
                _require_pos_int(op.get("issue_number"), f"operations[{idx}].issue_number")
                if "labels" in op and op["labels"] is not None:
                    if not isinstance(op["labels"], list) or not all(isinstance(x, str) and x.strip() for x in op["labels"]):
                        raise GitHubBrokerError(GITHUB_BROKER_INVALID_ARG, f"update_issue invalid labels (index {idx})", status_code=400)
            if op_type == "set_labels":
                _require_pos_int(op.get("issue_number"), f"operations[{idx}].issue_number")
                labels = op.get("labels")
                if not isinstance(labels, list) or not all(isinstance(x, str) and x.strip() for x in labels):
                    raise GitHubBrokerError(GITHUB_BROKER_INVALID_ARG, f"set_labels invalid labels (index {idx})", status_code=400)
            if op_type == "graphql_issue_op":
                mut_name = str(op.get("mutation") or "").strip()
                schema = _GRAPHQL_MUTATION_SCHEMAS.get(mut_name)
                if schema is None:
                    raise GitHubBrokerError(
                        GITHUB_OPERATION_FORBIDDEN,
                        f"GraphQL mutation {mut_name!r} forbidden (index {idx})",
                        status_code=403,
                    )
                variables = op.get("variables")
                if not isinstance(variables, Mapping):
                    raise GitHubBrokerError(GITHUB_BROKER_INVALID_ARG, f"graphql_issue_op variables must be a dict (index {idx})", status_code=400)
                extra_keys = set(variables.keys()) - schema["allowed_keys"]
                if extra_keys:
                    raise GitHubBrokerError(
                        GITHUB_OPERATION_FORBIDDEN,
                        f"Unexpected GraphQL variable keys {sorted(extra_keys)} for {mut_name} (index {idx})",
                        status_code=403,
                    )
                for id_key in schema["id_keys"]:
                    val = variables.get(id_key)
                    if not isinstance(val, str) or not val.strip():
                        raise GitHubBrokerError(
                            GITHUB_BROKER_INVALID_ARG,
                            f"GraphQL {mut_name} missing required string variable {id_key!r} (index {idx})",
                            status_code=400,
                        )

    def issue_batch(
        self,
        *,
        owner: str,
        repo: str,
        operations: Sequence[Mapping[str, Any]],
        lease: Mapping[str, Any] | None,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Phase-2 lease-gated GitHub issue-tracker batch (`MAX_APPROVALS = 1`)."""
        slug = self._assert_repo_allowed(owner, repo)
        if not isinstance(operations, Sequence) or isinstance(operations, (str, bytes)) or not operations:
            raise GitHubBrokerError(GITHUB_BROKER_INVALID_ARG, "operations must be a non-empty list", status_code=400)
        peer_patterns = self._verify_mutation_lease(slug, operations, lease)
        self._validate_operations_upfront(operations)

        # Fail closed unless repo metadata confirms HTTP 200 non-archived non-fork repository.
        repo_status, repo_info = self._request_json("GET", f"/repos/{slug}")
        if repo_status != 200 or not isinstance(repo_info, dict):
            raise GitHubBrokerError(
                GITHUB_REPO_NOT_WRITABLE,
                f"Unable to confirm writable status for {slug!r} (status={repo_status})",
                status_code=403,
            )
        if repo_info.get("archived") is True or repo_info.get("fork") is True:
            raise GitHubBrokerError(
                GITHUB_REPO_NOT_WRITABLE,
                f"Refusing writes to archived or fork repo {slug!r}",
                status_code=403,
            )

        if dry_run:
            return {"ok": True, "repo": slug, "dry_run": True, "validated_ops": len(operations), "max_approvals": 1}

        results: list[dict[str, Any]] = []
        backups: list[str] = []
        error_code: str | None = None
        receipt_path: Path | None = None
        node_meta_cache: dict[str, dict[str, Any]] = {}
        try:
            self._prefetch_graphql_issue_repo_meta(operations, node_meta_cache)
            for idx, op in enumerate(operations):
                op_type = str(op["op"]).strip()
                if op_type == "create_issue":
                    payload: dict[str, Any] = {"title": str(op["title"]).strip()}
                    if op.get("body") is not None:
                        payload["body"] = str(op["body"])
                    if isinstance(op.get("labels"), list):
                        payload["labels"] = [str(x) for x in op["labels"]]
                    st, resp = self._request_json("POST", f"/repos/{slug}/issues", body=payload, require_auth=True)
                    results.append({"index": idx, "op": op_type, "status": st, "response": resp})
                elif op_type == "update_issue":
                    num = int(op["issue_number"])
                    prior_st, prior = self._request_json("GET", f"/repos/{slug}/issues/{num}", require_auth=True)
                    if prior_st != 200 or not isinstance(prior, dict):
                        raise GitHubBrokerError(
                            "GITHUB_PRE_EDIT_FETCH_FAILED",
                            f"Pre-edit GET failed for {slug}#{num} (status={prior_st})",
                            status_code=502,
                        )
                    backup_path = self._write_pre_edit_backup(slug, num, prior)
                    backups.append(str(backup_path))
                    payload = {}
                    for field in ("title", "body", "state", "labels"):
                        if field in op and op[field] is not None:
                            payload[field] = op[field]
                    st, resp = self._request_json("PATCH", f"/repos/{slug}/issues/{num}", body=payload, require_auth=True)
                    results.append({"index": idx, "op": op_type, "issue_number": num, "status": st, "backup": str(backup_path), "response": resp})
                elif op_type == "set_labels":
                    num = int(op["issue_number"])
                    labels = [str(x) for x in op["labels"]]
                    st, resp = self._request_json(
                        "PUT",
                        f"/repos/{slug}/issues/{num}/labels",
                        body={"labels": labels},
                        require_auth=True,
                    )
                    results.append({"index": idx, "op": op_type, "issue_number": num, "status": st, "response": resp})
                elif op_type == "graphql_issue_op":
                    mut_name = str(op["mutation"]).strip()
                    schema = _GRAPHQL_MUTATION_SCHEMAS[mut_name]
                    variables = {k: op["variables"][k] for k in schema["allowed_keys"] if k in op["variables"]}
                    peer_keys = frozenset(schema.get("peer_id_keys") or ())
                    for id_key in schema["id_keys"]:
                        node_val = str(variables[id_key]).strip()
                        variables[id_key] = node_val
                        if id_key in peer_keys:
                            self._assert_graphql_node_allowlisted_peer(
                                node_val,
                                expected_slug=slug,
                                peer_patterns=peer_patterns,
                                node_meta_cache=node_meta_cache,
                            )
                        else:
                            self._assert_graphql_node_in_repo(
                                node_val,
                                slug,
                                node_meta_cache=node_meta_cache,
                            )
                    st, resp = self._request_json(
                        "POST",
                        "/graphql",
                        body={"query": schema["query"], "variables": variables},
                        require_auth=True,
                    )
                    results.append({"index": idx, "op": op_type, "mutation": mut_name, "status": st, "response": resp})
        except GitHubBrokerError as exc:
            error_code = exc.code
            raise
        except Exception as exc:
            error_code = type(exc).__name__
            raise
        finally:
            if results or error_code is not None:
                receipt_path = self._append_audit_receipt(
                    {
                        "ts": datetime.now(timezone.utc).isoformat(),
                        "repo": slug,
                        "operations_completed": len(results),
                        "operations_requested": len(operations),
                        "ops": [r["op"] for r in results],
                        "backups_count": len(backups),
                        "status": "ok" if error_code is None else "partial_or_failed",
                        "error_code": error_code,
                        "max_approvals": 1,
                    }
                )

        return {
            "ok": True,
            "repo": slug,
            "results": results,
            "backups": backups,
            "receipt_path": str(receipt_path) if receipt_path else "",
            "max_approvals": 1,
        }
