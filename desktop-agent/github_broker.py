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
    `/secrets*`, `/branches*`.
  - Pre-PATCH body backup + 0600 atomic JSONL audit receipt via `core/safe_fs.py`; raw token is
    never logged, returned, or forwarded into child processes.
"""

from __future__ import annotations

from datetime import datetime, timezone
import fnmatch
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import time
from typing import Any, Callable, Mapping, Sequence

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
)
MAX_ISSUE_BODY_CHARS = 65_536
MAX_BATCH_OPERATIONS = 50
_MAX_RECEIPT_FILE_BYTES = 4 * 1024 * 1024
_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_ALLOWED_BATCH_OPS: frozenset[str] = frozenset({
    "create_issue",
    "update_issue",
    "set_labels",
    "graphql_issue_op",
})
_ALLOWED_GRAPHQL_MUTATIONS: frozenset[str] = frozenset({
    "updateIssue",
    "addBlockedBy",
    "addSubIssue",
})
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
    """Validate GitHub owner/repo identifiers strictly against traversal or query injection."""
    o = str(owner or "").strip()
    r = str(repo or "").strip()
    if not _SLUG_RE.fullmatch(o) or not _SLUG_RE.fullmatch(r) or ".." in o or ".." in r:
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


def assert_path_not_forbidden(api_path: str) -> None:
    """Reject forbidden Git/code/merge/Actions/webhook/secret API paths with 403 GITHUB_OPERATION_FORBIDDEN."""
    raw = str(api_path or "").strip()
    if not raw or "://" in raw or ".." in raw or "\r" in raw or "\n" in raw:
        raise GitHubBrokerError(GITHUB_OPERATION_FORBIDDEN, f"Forbidden API path syntax: {raw!r}", status_code=403)
    for pat in _FORBIDDEN_PATH_PATTERNS:
        if pat.search(raw):
            raise GitHubBrokerError(
                GITHUB_OPERATION_FORBIDDEN,
                f"GitHub endpoint forbidden by host broker capability denylist: {raw}",
                status_code=403,
            )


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
        timeout_s: float = 15.0,
    ) -> None:
        self.allowed_targets = tuple(str(t).strip() for t in allowed_targets if str(t).strip())
        self.state_dir = Path(state_dir) if state_dir is not None else (Path.home() / ".chaos-control" / "github-broker")
        self._token_resolver = token_resolver
        self._transport = transport
        self._lease_verifier = lease_verifier
        self._timeout_s = float(timeout_s)
        self._conn: _IPv4HTTPSConnection | None = None

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def _resolve_token(self) -> str:
        if self._token_resolver is not None:
            return str(self._token_resolver() or "").strip()
        return str(os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or "").strip()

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
    ) -> tuple[int, Any]:
        assert_path_not_forbidden(path)
        token = self._resolve_token()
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
                return int(status), _redact_token(payload, token)

            raw_body = json.dumps(body, separators=(",", ":")).encode("utf-8") if body is not None else None
            for attempt in range(2):
                conn = self._ensure_conn()
                try:
                    conn.request(method, path, body=raw_body, headers=headers)
                    resp = conn.getresponse()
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
        receipt_path = self.state_dir / "github_broker_audit.jsonl"
        existing = read_regular_file(receipt_path, limit=_MAX_RECEIPT_FILE_BYTES)
        line = json.dumps(scrub_sensitive_telemetry(record), sort_keys=True, separators=(",", ":")) + "\n"
        encoded = (existing or b"") + line.encode("utf-8")
        if len(encoded) > _MAX_RECEIPT_FILE_BYTES:
            # Keep bounded tail of complete lines so receipt file never grows unbounded.
            tail = encoded[-(_MAX_RECEIPT_FILE_BYTES // 2) :]
            nl = tail.find(b"\n")
            encoded = tail[nl + 1 :] if nl != -1 else line.encode("utf-8")
        atomic_write_regular_file(receipt_path, encoded, mode=0o600, parent_mode=0o700)
        return receipt_path

    def _write_pre_edit_backup(self, slug: str, issue_number: int, prior_issue: Any) -> Path:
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
        valid_states = {"open", "closed", "all"}
        clean_state = state if state in valid_states else "open"
        clean_per_page = max(1, min(100, int(per_page)))
        sections = tuple(include) if include else ("repo",)
        out: dict[str, Any] = {"ok": True, "repo": slug, "phase0_readonly": True, "data": {}, "max_approvals": 1}

        for section in sections:
            if section == "repo":
                st, data = self._request_json("GET", f"/repos/{slug}")
                out["data"]["repo"] = {"status": st, "body": data}
            elif section == "issues":
                st, data = self._request_json("GET", f"/repos/{slug}/issues?state={clean_state}&per_page={clean_per_page}")
                out["data"]["issues"] = {"status": st, "body": data}
            elif section == "pulls":
                st, data = self._request_json("GET", f"/repos/{slug}/pulls?state={clean_state}&per_page={clean_per_page}")
                out["data"]["pulls"] = {"status": st, "body": data}
            elif section == "labels":
                st, data = self._request_json("GET", f"/repos/{slug}/labels?per_page={clean_per_page}")
                out["data"]["labels"] = {"status": st, "body": data}
            elif section in ("issue_types", "blocked_by"):
                o_slug, r_slug = slug.split("/", 1)
                if section == "issue_types":
                    gql = {
                        "query": "query($owner:String!,$name:String!){repository(owner:$owner,name:$name){issueTypes(first:50){nodes{id name}}}}",
                        "variables": {"owner": o_slug, "name": r_slug},
                    }
                else:
                    if issue_number is None or int(issue_number) <= 0:
                        raise GitHubBrokerError(GITHUB_BROKER_INVALID_ARG, "issue_number required for blocked_by", status_code=400)
                    gql = {
                        "query": "query($owner:String!,$name:String!,$num:Int!){repository(owner:$owner,name:$name){issue(number:$num){blockedBy(first:50){nodes{number title}}}}}",
                        "variables": {"owner": o_slug, "name": r_slug, "num": int(issue_number)},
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
    ) -> None:
        if not isinstance(lease, Mapping):
            raise GitHubBrokerError(UNLEASED_MUTATION_FORBIDDEN, "Signed CampaignApprovalLease required", status_code=403)
        if not lease.get("signature_b64") and not lease.get("sig"):
            raise GitHubBrokerError(UNLEASED_MUTATION_FORBIDDEN, "CampaignApprovalLease missing ECDSA P-256 signature", status_code=403)
        raw_budget = lease.get("max_approval_budget", 1)
        if isinstance(raw_budget, bool) or int(raw_budget) != 1:
            raise GitHubBrokerError(UNLEASED_MUTATION_FORBIDDEN, "Lease must enforce MAX_APPROVALS = 1", status_code=403)
        expires_at_ms = lease.get("expires_at_ms")
        if expires_at_ms is None or isinstance(expires_at_ms, bool) or int(expires_at_ms) < int(time.time() * 1000):
            raise GitHubBrokerError(UNLEASED_MUTATION_FORBIDDEN, "CampaignApprovalLease missing or expired", status_code=403)
        lease_repos = lease.get("allowed_repos")
        if not isinstance(lease_repos, (list, tuple)) or not is_repo_allowlisted(slug, [str(x) for x in lease_repos]):
            raise GitHubBrokerError(
                UNLEASED_MUTATION_FORBIDDEN,
                f"Repository {slug!r} not pinned in CampaignApprovalLease.allowed_repos",
                status_code=403,
            )
        raw_max_ops = lease.get("max_operations", MAX_BATCH_OPERATIONS)
        if isinstance(raw_max_ops, bool) or int(raw_max_ops) <= 0:
            raise GitHubBrokerError(UNLEASED_MUTATION_FORBIDDEN, "Invalid lease max_operations", status_code=403)
        max_ops = int(raw_max_ops)
        if len(operations) > max_ops or len(operations) > MAX_BATCH_OPERATIONS:
            raise GitHubBrokerError(
                UNLEASED_MUTATION_FORBIDDEN,
                f"Operation count {len(operations)} exceeds lease cap {min(max_ops, MAX_BATCH_OPERATIONS)}",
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
        self._verify_mutation_lease(slug, operations, lease)

        # Validate every operation upfront before issuing any write (fail-closed).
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
            if op_type in ("create_issue", "update_issue"):
                body_text = op.get("body")
                if body_text is not None and len(str(body_text)) > MAX_ISSUE_BODY_CHARS:
                    raise GitHubBrokerError(
                        GITHUB_BODY_TOO_LARGE,
                        f"Issue body exceeds {MAX_ISSUE_BODY_CHARS} chars at index {idx}",
                        status_code=400,
                    )
            if op_type == "graphql_issue_op":
                mut_name = str(op.get("mutation") or "").strip()
                if mut_name not in _ALLOWED_GRAPHQL_MUTATIONS:
                    raise GitHubBrokerError(
                        GITHUB_OPERATION_FORBIDDEN,
                        f"GraphQL mutation {mut_name!r} forbidden (index {idx})",
                        status_code=403,
                    )

        # Reject writes against archived or fork repositories.
        repo_status, repo_info = self._request_json("GET", f"/repos/{slug}")
        if repo_status == 200 and isinstance(repo_info, dict):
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
        for idx, op in enumerate(operations):
            op_type = str(op["op"]).strip()
            if op_type == "create_issue":
                title = str(op.get("title") or "").strip()
                if not title:
                    raise GitHubBrokerError(GITHUB_BROKER_INVALID_ARG, f"create_issue missing title (index {idx})", status_code=400)
                payload: dict[str, Any] = {"title": title}
                if op.get("body") is not None:
                    payload["body"] = str(op["body"])
                if isinstance(op.get("labels"), list):
                    payload["labels"] = [str(x) for x in op["labels"]]
                st, resp = self._request_json("POST", f"/repos/{slug}/issues", body=payload, require_auth=True)
                results.append({"index": idx, "op": op_type, "status": st, "response": resp})
            elif op_type == "update_issue":
                num = int(op.get("issue_number") or 0)
                if num <= 0:
                    raise GitHubBrokerError(GITHUB_BROKER_INVALID_ARG, f"update_issue invalid issue_number (index {idx})", status_code=400)
                _, prior = self._request_json("GET", f"/repos/{slug}/issues/{num}", require_auth=True)
                backup_path = self._write_pre_edit_backup(slug, num, prior)
                backups.append(str(backup_path))
                payload = {}
                for field in ("title", "body", "state", "labels"):
                    if field in op and op[field] is not None:
                        payload[field] = op[field]
                st, resp = self._request_json("PATCH", f"/repos/{slug}/issues/{num}", body=payload, require_auth=True)
                results.append({"index": idx, "op": op_type, "issue_number": num, "status": st, "backup": str(backup_path), "response": resp})
            elif op_type == "set_labels":
                num = int(op.get("issue_number") or 0)
                labels = op.get("labels")
                if num <= 0 or not isinstance(labels, list):
                    raise GitHubBrokerError(GITHUB_BROKER_INVALID_ARG, f"set_labels invalid args (index {idx})", status_code=400)
                st, resp = self._request_json(
                    "PUT",
                    f"/repos/{slug}/issues/{num}/labels",
                    body={"labels": [str(x) for x in labels]},
                    require_auth=True,
                )
                results.append({"index": idx, "op": op_type, "issue_number": num, "status": st, "response": resp})
            elif op_type == "graphql_issue_op":
                mut_name = str(op["mutation"]).strip()
                variables = dict(op.get("variables") or {})
                query_map = {
                    "updateIssue": "mutation($id:ID!,$issueTypeId:ID){updateIssue(input:{id:$id,issueTypeId:$issueTypeId}){issue{id}}}",
                    "addBlockedBy": "mutation($issueId:ID!,$blockingIssueId:ID!){addBlockedBy(input:{issueId:$issueId,blockingIssueId:$blockingIssueId}){issue{id}}}",
                    "addSubIssue": "mutation($issueId:ID!,$subIssueId:ID!){addSubIssue(input:{issueId:$issueId,subIssueId:$subIssueId}){issue{id}}}",
                }
                st, resp = self._request_json(
                    "POST",
                    "/graphql",
                    body={"query": query_map[mut_name], "variables": variables},
                    require_auth=True,
                )
                results.append({"index": idx, "op": op_type, "mutation": mut_name, "status": st, "response": resp})

        receipt = self._append_audit_receipt(
            {
                "ts": datetime.now(timezone.utc).isoformat(),
                "repo": slug,
                "operations_count": len(results),
                "ops": [r["op"] for r in results],
                "backups_count": len(backups),
                "max_approvals": 1,
            }
        )
        return {
            "ok": True,
            "repo": slug,
            "results": results,
            "backups": backups,
            "receipt_path": str(receipt),
            "max_approvals": 1,
        }
