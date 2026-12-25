"""Unit and adversarial security tests for core.knowledge_book_guard (RKN-CTL-E1 / #198)."""

from __future__ import annotations

import os
import stat
import tempfile
import time
import unittest
from pathlib import Path

from core.knowledge_book_guard import (
    AI_TDM_RESERVED,
    BOOK_LEASE_INVALID,
    BOOK_ORIGIN_FORBIDDEN,
    BOOK_PATH_FORBIDDEN,
    COOKIE_STORAGE_EXFIL_FORBIDDEN,
    EXECUTABLE_JS_PLUGIN_FORBIDDEN,
    MAX_APPROVALS,
    MAX_MCP_QUERY_BYTES,
    MAX_MCP_RESPONSE_BYTES,
    MCP_BRIDGE_PROTOCOL_ERROR,
    MID_RUN_APPROVALS_ALLOWED,
    ORIGIN_COURTESY_TRIPPED,
    POST_RUN_APPROVALS_ALLOWED,
    VAULT_SECRET_REDACTED,
    BookCrawlLease,
    BookGuardError,
    OriginCourtesyBreaker,
    authorize_book_page_url,
    evaluate_ai_reservation,
    scrub_captured_markdown,
    validate_mcp_bridge_frame,
    write_book_chapter_safe,
)


class TestKnowledgeBookGuard(unittest.TestCase):
    def setUp(self) -> None:
        self.lease = BookCrawlLease(
            allowed_origin="https://docs.example.com",
            allowed_path_prefix="/guide/",
            max_pages=25,
            approvals_consumed=1,
            mid_run_approval_policy="FORBIDDEN",
        )

    def test_lease_enforces_adr003_single_approval_and_max_pages(self) -> None:
        self.assertEqual(MAX_APPROVALS, 1)
        self.assertEqual(MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(POST_RUN_APPROVALS_ALLOWED, 0)

        for kwargs in (
            {"max_pages": 0},
            {"max_pages": 501},
            {"max_pages": True},
            {"approvals_consumed": 2},
            {"approvals_consumed": True},
            {"mid_run_approval_policy": "ALLOW"},
            {"post_run_approval_policy": "ALLOW"},
            {"allow_loopback_test": 1},
            {"allowed_path_prefix": "/guide/../admin"},
            {"allowed_path_prefix": "/guide/%2e%2e/admin"},
            {"allowed_path_prefix": "/guide?x=1"},
            {"allowed_path_prefix": "/guide//sub"},
            {"allowed_path_prefix": 123},
        ):
            with self.assertRaises(BookGuardError, msg=repr(kwargs)) as ctx:
                BookCrawlLease("https://docs.example.com", **kwargs)
            self.assertEqual(ctx.exception.code, BOOK_LEASE_INVALID)

        for bad_origin in (
            "https://docs.example.com/path",
            "https://docs.example.com?q=1",
            "https://docs.example.com#frag",
            "https://docs.example.com:0",
            "https://docs.example.com:",
            12345,
        ):
            with self.assertRaises(BookGuardError, msg=repr(bad_origin)) as ctx:
                BookCrawlLease(bad_origin)  # type: ignore[arg-type]
            self.assertEqual(ctx.exception.code, BOOK_LEASE_INVALID)

    def test_authorize_valid_and_prefix_boundary(self) -> None:
        res = authorize_book_page_url("https://DOCS.EXAMPLE.COM:443/guide/chapter-1", self.lease)
        self.assertTrue(res["ok"])
        self.assertEqual(res["origin"], "https://docs.example.com")
        self.assertEqual(res["path"], "/guide/chapter-1")

        for bad_url in (
            "https://docs.example.com/guide-evil/chapter",
            "https://other.example.com/guide/chapter-1",
            "https://user:pass@docs.example.com/guide/chapter-1",
            "http://docs.example.com/guide/chapter-1",
            "https://127.0.0.1/guide/chapter-1",
            "https://169.254.169.254/guide/latest",
            "https://10.0.0.5/guide/chapter-1",
            "https://[::1]/guide/chapter-1",
            "https://[::ffff:127.0.0.1]/guide/chapter-1",
            "file:///etc/passwd",
        ):
            with self.assertRaises(BookGuardError, msg=bad_url) as ctx:
                authorize_book_page_url(bad_url, self.lease)
            self.assertEqual(ctx.exception.code, BOOK_ORIGIN_FORBIDDEN)

    def test_authorize_ssrf_rfc3986_hardening(self) -> None:
        wide_lease = BookCrawlLease("https://docs.example.com", allowed_path_prefix="/")
        adversarial_urls = (
            # Non-str inputs
            None,
            123,
            b"https://docs.example.com/",
            # IPv4-mapped, NAT64, 6to4, Teredo, deprecated IPv4-compatible, CGNAT, Azure WireServer
            "https://[::ffff:7f00:1]/",
            "https://[::ffff:93.184.216.34]/",
            "https://[64:ff9b::127.0.0.1]/",
            "https://[64:ff9b:1::1]/",
            "https://[2002:7f00:0001::1]/",
            "https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/",
            "https://[::127.0.0.1]/",
            "https://100.64.0.1/",
            "https://168.63.129.16/",
            "https://[fe80::1%25eth0]/",
            # Octal, hex, decimal, short IPv4
            "https://0177.0.0.1/",
            "https://0x7f.0.0.1/",
            "https://0x7f000001/",
            "https://2130706433/",
            "https://127.1/",
            "https://127.0.1/",
            "https://00.0.0.0/",
            # Internal suffixes & single-label hosts
            "https://1.0.0.127.in-addr.arpa/",
            "https://home.arpa/",
            "https://foo.localhost/",
            "https://printer.local/",
            "https://metadata.google.internal/",
            "https://host.docker.internal/",
            "https://metadata/",
            "https://redis/",
            # Unicode dots & NFKC brackets/slashes
            "https://docs\u3002example\u3002com/",
            "https://127\uff0e0\uff0e0\uff0e1/",
            "https://\uff3b::1\uff3d/",
            "https://docs.example.com\uff0f@evil.example.org/",
            "https://evil.example.org\\@docs.example.com/",
            # Path traversal & encoded dots/slashes/NFKC dots
            "https://docs.example.com/guide/%2e%2e/admin",
            "https://docs.example.com/guide/%252e%252e/admin",
            "https://docs.example.com/guide/..%2fadmin",
            "https://docs.example.com/guide/..;/admin",
            "https://docs.example.com/guide/\uff0e\uff0e/admin",
            "https://docs.example.com/guide/../admin",
            # Malformed ports & whitespace/control
            "https://docs.example.com:0/guide/a",
            "https://docs.example.com:0443/guide/a",
            "https://docs.example.com:/guide/a",
            "https://docs.example.com/guide/a\r\nX-Injected: 1",
            " https://docs.example.com/guide/a",
            "//docs.example.com/guide/a",
        )
        for bad in adversarial_urls:
            with self.assertRaises(BookGuardError, msg=repr(bad)) as ctx:
                authorize_book_page_url(bad, wide_lease)  # type: ignore[arg-type]
            self.assertEqual(ctx.exception.code, BOOK_ORIGIN_FORBIDDEN)

        # Redirect chain & resolved IP SSRF hardening + str/bytes sequence rejection
        with self.assertRaises(BookGuardError) as ctx_chain:
            authorize_book_page_url(
                "https://docs.example.com/guide/a",
                self.lease,
                redirect_chain=["https://docs.example.com/guide/start", "https://169.254.169.254/latest"],
            )
        self.assertEqual(ctx_chain.exception.code, BOOK_ORIGIN_FORBIDDEN)

        with self.assertRaises(BookGuardError) as ctx_str_chain:
            authorize_book_page_url(
                "https://docs.example.com/guide/a",
                self.lease,
                redirect_chain="https://docs.example.com/guide/a",  # type: ignore[arg-type]
            )
        self.assertEqual(ctx_str_chain.exception.code, BOOK_ORIGIN_FORBIDDEN)

        for bad_ips in (
            "93.184.216.34",
            [],
            ["127.0.0.1"],
            ["::ffff:127.0.0.1"],
            ["64:ff9b::10.0.0.1"],
            ["100.64.1.5"],
            ["168.63.129.16"],
            ["fe80::1%eth0"],
        ):
            with self.assertRaises(BookGuardError, msg=repr(bad_ips)) as ctx_ip:
                authorize_book_page_url(
                    "https://docs.example.com/guide/a",
                    self.lease,
                    resolved_ips=bad_ips,  # type: ignore[arg-type]
                )
            self.assertEqual(ctx_ip.exception.code, BOOK_ORIGIN_FORBIDDEN)

        ok_pinned = authorize_book_page_url(
            "https://docs.example.com/guide/a",
            self.lease,
            redirect_chain=["https://docs.example.com/guide/old"],
            resolved_ips=["93.184.216.34"],
        )
        self.assertTrue(ok_pinned["ok"])

    def test_authorize_rejects_cross_origin_redirect(self) -> None:
        with self.assertRaises(BookGuardError) as ctx:
            authorize_book_page_url(
                "https://docs.example.com/guide/chapter-1",
                self.lease,
                redirect_from="https://evil.example.org/jump",
            )
        self.assertEqual(ctx.exception.code, BOOK_ORIGIN_FORBIDDEN)

    def test_authorize_explicit_loopback_test_flag(self) -> None:
        loop_lease = BookCrawlLease(
            allowed_origin="http://127.0.0.1:8080",
            allowed_path_prefix="/docs",
            allow_loopback_test=True,
        )
        res = authorize_book_page_url("http://127.0.0.1:8080/docs/index.html", loop_lease)
        self.assertTrue(res["ok"])

        # Even with allow_loopback_test=True, non-canonical numeric IPv4 and IPv4-mapped IPv6 stay blocked.
        for bad in (
            "http://0177.0.0.1:8080/docs/index.html",
            "http://127.1:8080/docs/index.html",
            "http://[::ffff:127.0.0.1]:8080/docs/index.html",
        ):
            with self.assertRaises(BookGuardError, msg=bad) as ctx:
                authorize_book_page_url(bad, loop_lease)
            self.assertEqual(ctx.exception.code, BOOK_ORIGIN_FORBIDDEN)

    def test_scrub_markdown_redacts_secrets_and_blocks_cookies_and_js(self) -> None:
        fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzNDUifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
        raw = (
            "# Chapter\n"
            "Basic concepts of HTTP authentication.\n"
            "Authorization: Bearer super-secret-token-12345\n"
            "Proxy-Authorization: Basic dXNlcjpwYXNz\n"
            "Cookie: sid=abcdef123456\n"
            "Set-Cookie: session=xyz987\n"
            "prefix_Bearer underscore_bearer_tok999\n"
            "prefix_Basic YWRtaW46c2VjcmV0\n"
            '{"Authorization": "Bearer json_plain_tok_555", "X-CSRF-Token": "json_csrf_888"}\n'
            '{\\"Proxy-Authorization\\": \\"Basic ZXNjc2VjcmV0\\", \\"Cookie\\": \\"esc_sid=444\\"}\n'
            "Link: https://docs.example.com/cb?access_token=oauth999&csrf_token=csrf777\n"
            "Placeholder: %vault:api_token% and \\u0025vault:esc_token\\u0025 and %25vault%3Aurl_tok%25\n"
            f"JWT: {fake_jwt}\n"
            'Raw: MY_SUPER_VAULT_VALUE and escaped "MY_\\"QUOTE\\"_VAL"\n'
        )
        out = scrub_captured_markdown(raw, vault_secrets=("MY_SUPER_VAULT_VALUE", 'MY_"QUOTE"_VAL'))
        self.assertIn(VAULT_SECRET_REDACTED, out)
        # Preserve normal English prose containing "Basic"
        self.assertIn("Basic concepts of HTTP authentication.", out)
        for leak in (
            "super-secret-token-12345",
            "dXNlcjpwYXNz",
            "abcdef123456",
            "xyz987",
            "underscore_bearer_tok999",
            "YWRtaW46c2VjcmV0",
            "json_plain_tok_555",
            "json_csrf_888",
            "ZXNjc2VjcmV0",
            "esc_sid=444",
            "oauth999",
            "csrf777",
            "MY_SUPER_VAULT_VALUE",
            'MY_\\"QUOTE\\"_VAL',
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV",
        ):
            self.assertNotIn(leak, out)
        self.assertNotIn("%vault:api_token%", out)
        self.assertNotIn("\\u0025vault:esc_token\\u0025", out)
        self.assertNotIn("%25vault%3Aurl_tok%25", out)

        for cookie_payload in (
            '{"cookies": [{"name": "sid", "value": "secret"}]}',
            '{"cookies": [{"name": "sid", "flags": ["x"], "value": "secret"}]}',
            '{\\"storageState\\": {}}',
            '{"origins": [{"origin": "https://a.example", "localStorage": []}]}',
            "# Netscape HTTP Cookie File\n.example.com\tTRUE\t/\tTRUE\t0\tsid\tval",
        ):
            with self.assertRaises(BookGuardError, msg=cookie_payload) as ctx:
                scrub_captured_markdown(cookie_payload)
            self.assertEqual(ctx.exception.code, COOKIE_STORAGE_EXFIL_FORBIDDEN)

        for js_payload in (
            "<script>alert(1)</script>",
            "module.exports = () => {}",
            "export default function run() {}",
            "const fs = require('node:fs');",
            "const fn = new Function('return 1');",
            "```js plugin\nconsole.log(1)\n```",
        ):
            with self.assertRaises(BookGuardError, msg=js_payload) as ctx:
                scrub_captured_markdown(js_payload)
            self.assertEqual(ctx.exception.code, EXECUTABLE_JS_PLUGIN_FORBIDDEN)

        # Reject bare str/bytes for vault_secrets and non-str markdown
        with self.assertRaises(BookGuardError) as ctx_s:
            scrub_captured_markdown("hello", vault_secrets="SECRET")  # type: ignore[arg-type]
        self.assertEqual(ctx_s.exception.code, BOOK_LEASE_INVALID)
        with self.assertRaises(BookGuardError) as ctx_m:
            scrub_captured_markdown(b"hello")  # type: ignore[arg-type]
        self.assertEqual(ctx_m.exception.code, BOOK_LEASE_INVALID)

    def test_scrub_markdown_linear_time_no_redos(self) -> None:
        adversarial = (
            '"cookies": [{' * 2000
            + "\n"
            + ("<scriptx " * 3000)
            + "\n"
            + ("eyJ" * 3000)
            + "\n"
            + ('"authorization": "' + "a" * 20000)
        )
        t0 = time.monotonic()
        out = scrub_captured_markdown(adversarial)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 1.0, f"Scrubber took {elapsed:.3f}s on adversarial input")
        self.assertIsInstance(out, str)

    def test_write_book_chapter_safe_and_traversal_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Valid 0700 dir under /tmp succeeds, creates 0700 subdir & 0600 file
            out = write_book_chapter_safe(root, "chapters/01-intro.md", "# Intro\n")
            self.assertEqual(out.read_text(encoding="utf-8"), "# Intro\n")
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(out.parent.stat().st_mode), 0o700)

            # Idempotent overwrite of an existing 0600 chapter succeeds
            out2 = write_book_chapter_safe(root, "chapters/01-intro.md", "# Intro v2\n")
            self.assertEqual(out2.read_text(encoding="utf-8"), "# Intro v2\n")
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(out2.stat().st_mode), 0o600)

            # Nested non-existent root under valid 0700 parent succeeds
            nested_out = write_book_chapter_safe(root / "book-new" / "v1", "ch1.md", "# Ch1\n")
            self.assertEqual(nested_out.read_text(encoding="utf-8"), "# Ch1\n")
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(nested_out.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(nested_out.parent.stat().st_mode), 0o700)

            for bad_rel in (
                "../escape.md",
                "a/./b.md",
                "/abs.md",
                "a\\b.md",
                "a//b.md",
                "%2e%2e/x.md",
                "\uff0e\uff0e/x.md",
                "CON.md",
                "sub/NUL",
                "bad:ads.md",
            ):
                with self.assertRaises(BookGuardError, msg=bad_rel) as ctx:
                    write_book_chapter_safe(root, bad_rel, "nope")
                self.assertEqual(ctx.exception.code, BOOK_PATH_FORBIDDEN)

            # Non-str content rejected
            with self.assertRaises(BookGuardError) as ctx_type:
                write_book_chapter_safe(root, "ch.md", b"bytes")  # type: ignore[arg-type]
            self.assertEqual(ctx_type.exception.code, BOOK_PATH_FORBIDDEN)

            # Symlinked subdir, symlinked root, loose directory mode, loose target file, and FIFO rejected
            sym_dir = root / "sym"
            outside = Path(tempfile.mkdtemp())
            try:
                os.symlink(outside, sym_dir)
                with self.assertRaises(BookGuardError) as ctx:
                    write_book_chapter_safe(root, "sym/ch.md", "escape")
                self.assertEqual(ctx.exception.code, BOOK_PATH_FORBIDDEN)

                # Symlinked root_dir itself must be rejected (not silently resolved)
                with self.assertRaises(BookGuardError) as ctx_root:
                    write_book_chapter_safe(sym_dir, "ch.md", "escape")
                self.assertEqual(ctx_root.exception.code, BOOK_PATH_FORBIDDEN)

                # Symlinked ancestor of root_dir must be rejected
                with self.assertRaises(BookGuardError) as ctx_anc:
                    write_book_chapter_safe(sym_dir / "nested", "ch.md", "escape")
                self.assertEqual(ctx_anc.exception.code, BOOK_PATH_FORBIDDEN)

                if os.name == "posix":
                    loose_dir = root / "loose_dir"
                    loose_dir.mkdir(mode=0o755)
                    os.chmod(loose_dir, 0o755)
                    with self.assertRaises(BookGuardError) as ctx_ld:
                        write_book_chapter_safe(root, "loose_dir/ch.md", "nope")
                    self.assertEqual(ctx_ld.exception.code, BOOK_PATH_FORBIDDEN)

                    loose_file = root / "loose.md"
                    loose_file.write_text("old", encoding="utf-8")
                    os.chmod(loose_file, 0o644)
                    with self.assertRaises(BookGuardError) as ctx_lf:
                        write_book_chapter_safe(root, "loose.md", "new")
                    self.assertEqual(ctx_lf.exception.code, BOOK_PATH_FORBIDDEN)

                    fifo = root / "pipe.md"
                    os.mkfifo(fifo, 0o600)
                    with self.assertRaises(BookGuardError) as ctx_fifo:
                        write_book_chapter_safe(root, "pipe.md", "nope")
                    self.assertEqual(ctx_fifo.exception.code, BOOK_PATH_FORBIDDEN)

                    sym_leaf = root / "sym_leaf.md"
                    os.symlink(outside / "target.md", sym_leaf)
                    with self.assertRaises(BookGuardError) as ctx_sl:
                        write_book_chapter_safe(root, "sym_leaf.md", "nope")
                    self.assertEqual(ctx_sl.exception.code, BOOK_PATH_FORBIDDEN)
            finally:
                if sym_dir.is_symlink():
                    sym_dir.unlink()
                outside.rmdir()

    def test_cli_tdm_courtesy_and_mcp_bridge_guards(self) -> None:
        r1 = evaluate_ai_reservation("User-agent: *\nContent-Signal: search=yes, ai-train=no\n")
        self.assertTrue(r1["reserved"])
        self.assertEqual(r1["code"], AI_TDM_RESERVED)
        r2 = evaluate_ai_reservation("", '[{"location": "/", "tdm-reservation": 1}]')
        self.assertEqual(r2["source"], "tdmrep.json")
        # bool true must not be conflated with integer 1
        self.assertFalse(evaluate_ai_reservation("", '[{"location": "/", "tdm-reservation": true}]')["reserved"])
        self.assertFalse(evaluate_ai_reservation("User-agent: *\nAllow: /\n")["reserved"])

        breaker = OriginCourtesyBreaker(max_refusals=2, max_retry_after_sec=60.0)
        breaker.record_outcome("https://docs.example.com", refused=True)
        # Canonical alias shares the same breaker bucket
        with self.assertRaises(BookGuardError) as ctx:
            breaker.record_outcome("https://DOCS.EXAMPLE.COM:443", refused=True)
        self.assertEqual(ctx.exception.code, ORIGIN_COURTESY_TRIPPED)
        with self.assertRaises(BookGuardError):
            breaker.check_before_fetch("https://docs.example.com")
        # Subsequent refused=False cannot untrip a tripped origin
        with self.assertRaises(BookGuardError):
            breaker.record_outcome("https://docs.example.com", refused=False)

        breaker2 = OriginCourtesyBreaker()
        with self.assertRaises(BookGuardError) as ctx2:
            breaker2.record_outcome("https://slow.example.com", retry_after_sec=120.0)
        self.assertEqual(ctx2.exception.code, ORIGIN_COURTESY_TRIPPED)

        # Reject NaN / inf / negative / bool retry_after_sec and bad constructor args
        for bad_retry in (float("nan"), float("inf"), float("-inf"), -1.0, True):
            with self.assertRaises(BookGuardError, msg=repr(bad_retry)):
                OriginCourtesyBreaker().record_outcome("https://docs.example.com", retry_after_sec=bad_retry)  # type: ignore[arg-type]
        for bad_cfg in (
            {"max_refusals": True},
            {"max_refusals": 0},
            {"max_retry_after_sec": float("nan")},
            {"max_retry_after_sec": float("inf")},
            {"max_retry_after_sec": 0.0},
            {"max_retry_after_sec": True},
        ):
            with self.assertRaises(BookGuardError, msg=repr(bad_cfg)):
                OriginCourtesyBreaker(**bad_cfg)  # type: ignore[arg-type]

        ok = validate_mcp_bridge_frame(b'{"method":"search"}', expected_collection="Docs", echoed_collection="Docs")
        self.assertTrue(ok["ok"])
        with self.assertRaises(BookGuardError) as ctx3:
            validate_mcp_bridge_frame(b"x" * (MAX_MCP_QUERY_BYTES + 1), is_query=True)
        self.assertEqual(ctx3.exception.code, MCP_BRIDGE_PROTOCOL_ERROR)
        with self.assertRaises(BookGuardError) as ctx4:
            validate_mcp_bridge_frame(b"{}", expected_collection="Docs", echoed_collection=None)
        self.assertEqual(ctx4.exception.code, MCP_BRIDGE_PROTOCOL_ERROR)
        # Reject str payload, empty bytes, non-bool is_query, control-char collection
        with self.assertRaises(BookGuardError):
            validate_mcp_bridge_frame("{}", is_query=True)  # type: ignore[arg-type]
        with self.assertRaises(BookGuardError):
            validate_mcp_bridge_frame(b"", is_query=True)
        with self.assertRaises(BookGuardError):
            validate_mcp_bridge_frame(b"{}", is_query=1)  # type: ignore[arg-type]
        with self.assertRaises(BookGuardError):
            validate_mcp_bridge_frame(b"{}", expected_collection="Docs\n", echoed_collection="Docs\n")
        self.assertEqual(MAX_MCP_RESPONSE_BYTES, 64 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
