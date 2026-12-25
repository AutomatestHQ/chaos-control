"""Unit and adversarial security tests for core.knowledge_book_guard (RKN-CTL-E1 / #198)."""

from __future__ import annotations

import os
import stat
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path

from core.knowledge_book_guard import (
    AI_TDM_RESERVED,
    BOOK_LEASE_INVALID,
    BOOK_ORIGIN_FORBIDDEN,
    BOOK_PATH_FORBIDDEN,
    COOKIE_STORAGE_EXFIL_FORBIDDEN,
    EXECUTABLE_JS_PLUGIN_FORBIDDEN,
    MAX_APPROVALS,
    MAX_BOOK_CHAPTER_BYTES,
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
            "https://docs.example.com.",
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
            # Trailing-dot hostnames (P2-11)
            "https://docs.example.com./",
            "https://docs.example.com.:443/",
            # IPv4-mapped, NAT64, 6to4, Teredo, 6to4-relay, deprecated IPv4-compatible, CGNAT, Azure WireServer
            "https://[::ffff:7f00:1]/",
            "https://[::ffff:93.184.216.34]/",
            "https://[64:ff9b::127.0.0.1]/",
            "https://[64:ff9b:1::1]/",
            "https://[2002:7f00:0001::1]/",
            "https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/",
            "https://192.88.99.1/",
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
            # Path traversal: 1x/2x/4x/10x encoded, UTF-8 NFKC encoded dots, matrix params (P0-2)
            "https://docs.example.com/guide/%2e%2e/admin",
            "https://docs.example.com/guide/%252e%252e/admin",
            "https://docs.example.com/guide/%2525252e%2525252e/admin",
            "https://docs.example.com/guide/%2525252525252525252e/admin",
            "https://docs.example.com/guide/%ef%bc%8e%ef%bc%8e/admin",
            "https://docs.example.com/guide/..%2fadmin",
            "https://docs.example.com/guide/..;/admin",
            "https://docs.example.com/guide/a;../admin",
            "https://docs.example.com/guide/a;./admin",
            "https://docs.example.com/guide/.;/admin",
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

        # Redirect chain & resolved IP SSRF hardening + Sequence enforcement (P1-6)
        with self.assertRaises(BookGuardError) as ctx_chain:
            authorize_book_page_url(
                "https://docs.example.com/guide/a",
                self.lease,
                redirect_chain=["https://docs.example.com/guide/start", "https://169.254.169.254/latest"],
            )
        self.assertEqual(ctx_chain.exception.code, BOOK_ORIGIN_FORBIDDEN)

        for bad_seq in (
            "https://docs.example.com/guide/a",
            {"https://docs.example.com/guide/a"},
            (u for u in ("https://docs.example.com/guide/a",)),
        ):
            with self.assertRaises(BookGuardError, msg=repr(bad_seq)) as ctx_seq:
                authorize_book_page_url(
                    "https://docs.example.com/guide/a",
                    self.lease,
                    redirect_chain=bad_seq,  # type: ignore[arg-type]
                )
            self.assertEqual(ctx_seq.exception.code, BOOK_ORIGIN_FORBIDDEN)

        for bad_ips in (
            "93.184.216.34",
            {"93.184.216.34"},
            (ip for ip in ("93.184.216.34",)),
            [],
            ["127.0.0.1"],
            ["::ffff:127.0.0.1"],
            ["64:ff9b::10.0.0.1"],
            ["100.64.1.5"],
            ["168.63.129.16"],
            ["192.88.99.1"],
            ["fe80::1%eth0"],
        ):
            with self.assertRaises(BookGuardError, msg=repr(bad_ips)) as ctx_ip:
                authorize_book_page_url(
                    "https://docs.example.com/guide/a",
                    self.lease,
                    resolved_ips=bad_ips,  # type: ignore[arg-type]
                )
            self.assertEqual(ctx_ip.exception.code, BOOK_ORIGIN_FORBIDDEN)

        # P1-6: Public origin lease with allow_loopback_test=True MUST STILL reject loopback resolved_ips!
        public_with_loop_flag = BookCrawlLease(
            allowed_origin="https://docs.example.com",
            allowed_path_prefix="/guide/",
            allow_loopback_test=True,
        )
        with self.assertRaises(BookGuardError) as ctx_rebind:
            authorize_book_page_url(
                "https://docs.example.com/guide/a",
                public_with_loop_flag,
                resolved_ips=["127.0.0.1"],
            )
        self.assertEqual(ctx_rebind.exception.code, BOOK_ORIGIN_FORBIDDEN)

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
        res = authorize_book_page_url(
            "http://127.0.0.1:8080/docs/index.html",
            loop_lease,
            resolved_ips=["127.0.0.1"],
        )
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
        # Construct synthetic test fixtures via concatenation so check_zero_pii.py never flags them.
        fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzNDUifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        fake_gh = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWx"
        fake_gh_pat = "github_pat_" + "11AABBCCDD_eeffgghhiijjkkllmm"
        fake_openai = "sk-proj-" + "XyZ0123456789abcdefgh"
        fake_anthropic = "sk-ant-" + "AbC0123456789abcdefgh"
        fake_slack = "xoxb-" + "998877665544-aaBBccDDee"
        fake_pem = (
            "-----BEGIN " + "RSA PRIVATE KEY-----\n"
            "MIIEowIBAAKCAQEAtokenbody0123456789abcdef\n"
            "-----END " + "RSA PRIVATE KEY-----"
        )
        raw = (
            "# Chapter\n"
            "Basic concepts of HTTP authentication.\n"
            "Authorization: Bearer super-secret-token-12345\n"
            "Proxy-Authorization: Basic dXNlcjpwYXNz\n"
            "Cookie: sid=abcdef123456\n"
            "Set-Cookie: session=xyz987\n"
            'curl -H "Cookie: inline_sid=inline999" -H "X-Access-Token: inline_acc_777"\n'
            "prefix_Bearer underscore_bearer_tok999\n"
            "prefix_Basic YWRtaW46c2VjcmV0\n"
            '{"Authorization": "Bearer json_plain_tok_555", "X-CSRF-Token": "json_csrf_888", "X-Access-Token": "json_acc_333"}\n'
            '{\\"Proxy-Authorization\\": \\"Basic ZXNjc2VjcmV0\\", \\"Cookie\\": \\"esc_sid=444\\"}\n'
            "Link: https://docs.example.com/cb?access_token=oauth999&csrf_token=csrf777\n"
            "Placeholder: %vault:api_token% \\u0025vault:esc_token\\u0025 %25vault:colon_tok%25 %25vault%3Aurl_tok%25 \uff05vault:nfkc_tok\uff05\n"
            f"Providers: x_{fake_aws} x_{fake_gh} x_{fake_gh_pat} x_{fake_openai} x_{fake_anthropic} x_{fake_slack}\n"
            f"PEM:\n{fake_pem}\n"
            f"JWT: {fake_jwt}\n"
            'Raw: MY_SUPER_VAULT_VALUE and escaped "MY_\\"QUOTE\\"_VAL"\n'
        )
        out = scrub_captured_markdown(raw, vault_secrets=("MY_SUPER_VAULT_VALUE", 'MY_"QUOTE"_VAL'))
        self.assertIn(VAULT_SECRET_REDACTED, out)
        self.assertIn("Basic concepts of HTTP authentication.", out)
        for leak in (
            "super-secret-token-12345",
            "dXNlcjpwYXNz",
            "abcdef123456",
            "xyz987",
            "inline_sid=inline999",
            "inline_acc_777",
            "underscore_bearer_tok999",
            "YWRtaW46c2VjcmV0",
            "json_plain_tok_555",
            "json_csrf_888",
            "json_acc_333",
            "ZXNjc2VjcmV0",
            "esc_sid=444",
            "oauth999",
            "csrf777",
            fake_aws,
            fake_gh,
            fake_gh_pat,
            fake_openai,
            fake_anthropic,
            fake_slack,
            "MIIEowIBAAKCAQEAtokenbody0123456789abcdef",
            "MY_SUPER_VAULT_VALUE",
            'MY_\\"QUOTE\\"_VAL',
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV",
        ):
            self.assertNotIn(leak, out)
        for vtok in (
            "%vault:api_token%",
            "\\u0025vault:esc_token\\u0025",
            "%25vault:colon_tok%25",
            "%25vault%3Aurl_tok%25",
            "\uff05vault:nfkc_tok\uff05",
        ):
            self.assertNotIn(vtok, out)

        # Verify each provider token & PEM block is redacted in complete isolation (no pre-filter blind spot).
        for single_secret in (fake_aws, fake_gh, fake_gh_pat, fake_openai, fake_anthropic, fake_slack, fake_pem):
            isolated = scrub_captured_markdown(f"tok_{single_secret}")
            self.assertIn(VAULT_SECRET_REDACTED, isolated, msg=single_secret[:16])
            self.assertNotIn(single_secret, isolated)

        # P0-3 (R2): inline quoted headers & idempotency on already-redacted Authorization marker
        inline_quoted = scrub_captured_markdown(
            'note Cookie: "sid=quoted_cookie_777" and x-api-key: "quoted_key_888" and x-auth-token: `bt_tok_999`'
        )
        for leak in ("quoted_cookie_777", "quoted_key_888", "bt_tok_999"):
            self.assertNotIn(leak, inline_quoted)
        self.assertIn(VAULT_SECRET_REDACTED, inline_quoted)
        already = f"prefix Authorization: [{VAULT_SECRET_REDACTED}]"
        self.assertEqual(scrub_captured_markdown(already), already)

        # P2-1 (R2): my_eval(x) must NOT false-positive as JS eval(
        self.assertEqual(scrub_captured_markdown("result = my_eval(x)"), "result = my_eval(x)")

        # P0-3 + P0-2 (R2) + P1-2 (R2): full-array scan past 4096B, escaped JSON \\\", multiline \s*, headerless + #HttpOnly_ Netscape rows
        padded_cookie_arr = '{"cookies":\n[\n  {"name": "p", "pad": "' + ("a" * 5000) + ']still_in_str", "value": "secret"}\n]}'
        escaped_cookie_with_bs_quote = (
            r'{\"cookies\": [{\"name\": \"a\\\"b]c\", \"value\": \"secret\"}]}'
        )
        for cookie_payload in (
            '{"cookies": [{"name": "sid", "value": "secret"}]}',
            '{"cookies": [{"name": "sid", "flags": ["x"], "value": "secret"}]}',
            padded_cookie_arr,
            escaped_cookie_with_bs_quote,
            '{\\"storageState\\": {}}',
            '{"origins":\n[\n  {"origin": "https://a.example", "localStorage": []}\n]}',
            "# Netscape HTTP Cookie File\n.example.com\tTRUE\t/\tTRUE\t0\tsid\tval",
            ".example.com\tTRUE\t/\tTRUE\t1999999999\tsession_id\tabcdef123456",
            "#HttpOnly_.example.com\tTRUE\t/\tTRUE\t1999999999\tsession_id\tabcdef123456",
        ):
            with self.assertRaises(BookGuardError, msg=cookie_payload[:80]) as ctx:
                scrub_captured_markdown(cookie_payload)
            self.assertEqual(ctx.exception.code, COOKIE_STORAGE_EXFIL_FORBIDDEN)

        # P2-10: expanded JS plugin & markdown javascript: clauses
        for js_payload in (
            "<script>alert(1)</script>",
            "module.exports\n= () => {}",
            "export default function run() {}",
            "export default () => 42",
            "export default { run: 1 }",
            "const fs = require('node:fs');",
            "const cp = require(`child_process`);",
            "import fs from 'node:fs';",
            "const fn = new Function('return 1');",
            "eval('1+1')",
            "```js plugin\nconsole.log(1)\n```",
            "~~~javascript plugin\nconsole.log(1)\n~~~",
            "[click](javascript:alert(1))",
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
        # Warm up regex caches and measure best-of-3 to avoid noisy shared-CI VM jitter.
        def _best_ms(payload: str, runs: int = 3) -> float:
            scrub_captured_markdown(payload)
            best = float("inf")
            for _ in range(runs):
                t0 = time.perf_counter()
                scrub_captured_markdown(payload)
                best = min(best, (time.perf_counter() - t0) * 1000.0)
            return best

        # P0-1 exact repro: 40k spaces + "authorization:" must finish well under ReDoS bounds
        repro_40k = (" " * 40000) + "authorization:"
        repro_ms = _best_ms(repro_40k)
        self.assertLess(repro_ms, 100.0, f"40k whitespace ReDoS repro took {repro_ms:.2f} ms")

        # P0-1 (R2) exact repro: 2000 unclosed BEGIN + 2000 non-matching END PEM headers must scale linearly
        pem_500 = (("-----BEGIN " + "PRIVATE KEY-----\n") * 500) + (("-----END " + "CERTIFICATE-----\n") * 500)
        pem_2000 = (("-----BEGIN " + "PRIVATE KEY-----\n") * 2000) + (("-----END " + "CERTIFICATE-----\n") * 2000)
        pem_4000 = (("-----BEGIN " + "PRIVATE KEY-----\n") * 4000) + (("-----END " + "CERTIFICATE-----\n") * 4000)
        pem_500_ms = _best_ms(pem_500)
        pem_ms = _best_ms(pem_2000)
        pem_4000_ms = _best_ms(pem_4000)
        self.assertLess(pem_ms, 150.0, f"2000-header PEM DoS repro took {pem_ms:.2f} ms")
        # 8x input: linear is ~8x, quadratic is ~64x; allow generous CI noise headroom below quadratic.
        scale_ratio = pem_4000_ms / max(pem_500_ms, 0.5)
        self.assertLess(
            scale_ratio,
            24.0,
            f"PEM scrubber scaling looks superlinear: 500={pem_500_ms:.2f}ms 4000={pem_4000_ms:.2f}ms ({scale_ratio:.1f}x)",
        )

        adversarial = (
            '"cookies": [{' * 2000
            + "\n"
            + ("<scriptx " * 3000)
            + "\n"
            + ("import " * 3000)
            + "\n"
            + ("eyJ" * 3000)
            + "\n"
            + ("-----BEGIN " + "PRIVATE KEY-----\n") * 500
            + ('"authorization": "' + "a" * 20000)
        )
        t0 = time.perf_counter()
        out = scrub_captured_markdown(adversarial)
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 0.5, f"Scrubber took {elapsed:.3f}s on adversarial input")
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

            # P1-7: chapter size cap, lone surrogates, and '..' in root_dir
            with self.assertRaises(BookGuardError) as ctx_cap:
                write_book_chapter_safe(root, "big.md", "x" * 64, max_bytes=32)
            self.assertEqual(ctx_cap.exception.code, BOOK_PATH_FORBIDDEN)
            with self.assertRaises(BookGuardError) as ctx_over_max:
                write_book_chapter_safe(root, "big.md", "ok", max_bytes=MAX_BOOK_CHAPTER_BYTES + 1)
            self.assertEqual(ctx_over_max.exception.code, BOOK_PATH_FORBIDDEN)
            with self.assertRaises(BookGuardError) as ctx_surr:
                write_book_chapter_safe(root, "bad.md", "bad\ud800text")
            self.assertEqual(ctx_surr.exception.code, BOOK_PATH_FORBIDDEN)
            with self.assertRaises(BookGuardError) as ctx_dotdot:
                write_book_chapter_safe(root / "sub" / "..", "ch.md", "nope")
            self.assertEqual(ctx_dotdot.exception.code, BOOK_PATH_FORBIDDEN)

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

            with self.assertRaises(BookGuardError) as ctx_type:
                write_book_chapter_safe(root, "ch.md", b"bytes")  # type: ignore[arg-type]
            self.assertEqual(ctx_type.exception.code, BOOK_PATH_FORBIDDEN)

            # Symlinked subdir, symlinked root, symlinked ancestor, loose dir/file, FIFO, symlink leaf
            sym_dir = root / "sym"
            outside = Path(tempfile.mkdtemp())
            try:
                os.symlink(outside, sym_dir)
                with self.assertRaises(BookGuardError) as ctx:
                    write_book_chapter_safe(root, "sym/ch.md", "escape")
                self.assertEqual(ctx.exception.code, BOOK_PATH_FORBIDDEN)

                with self.assertRaises(BookGuardError) as ctx_root:
                    write_book_chapter_safe(sym_dir, "ch.md", "escape")
                self.assertEqual(ctx_root.exception.code, BOOK_PATH_FORBIDDEN)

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
        # P1-5: BOM stripping, semicolon delimiter, fail-closed corrupt/non-dict/non-list tdmrep, "1" vs bool/float
        r1 = evaluate_ai_reservation("\ufeffUser-agent: *\nContent-Signal: search=yes; ai-train=no\n")
        self.assertTrue(r1["reserved"])
        self.assertEqual(r1["code"], AI_TDM_RESERVED)
        r2 = evaluate_ai_reservation("", '\ufeff[{"location": "/", "tdm-reservation": 1}]')
        self.assertEqual(r2["source"], "tdmrep.json")
        r3 = evaluate_ai_reservation("", '[{"location": "/", "tdm-reservation": " 1 "}]')
        self.assertTrue(r3["reserved"])
        for fail_closed_tdm in ("{not valid json", "123", '"nope"', '["bad_elem"]'):
            rf = evaluate_ai_reservation("", fail_closed_tdm)
            self.assertTrue(rf["reserved"], msg=fail_closed_tdm)
            self.assertEqual(rf["code"], AI_TDM_RESERVED)
        self.assertFalse(evaluate_ai_reservation("", '[{"location": "/", "tdm-reservation": true}]')["reserved"])
        self.assertFalse(evaluate_ai_reservation("", '[{"location": "/", "tdm-reservation": 1.0}]')["reserved"])
        self.assertFalse(evaluate_ai_reservation("User-agent: *\nAllow: /\n")["reserved"])

        # P1-8: OriginCourtesyBreaker canonicalization, +inf trip, cooldowns, HTTP-date, _tripped cap
        now_mono = [1000.0]
        now_utc = [datetime(2026, 12, 25, 12, 0, 0, tzinfo=timezone.utc)]
        breaker = OriginCourtesyBreaker(
            max_refusals=2,
            max_retry_after_sec=60.0,
            clock=lambda: now_mono[0],
            wall_clock=lambda: now_utc[0],
        )
        # Cooldown within 60s blocks until clock advances
        breaker.record_outcome("https://cool.example.com", retry_after_sec=10.0)
        with self.assertRaises(BookGuardError) as ctx_cd:
            breaker.check_before_fetch("https://cool.example.com")
        self.assertEqual(ctx_cd.exception.code, ORIGIN_COURTESY_TRIPPED)
        now_mono[0] += 11.0
        breaker.check_before_fetch("https://cool.example.com")

        # RFC 9110 HTTP-date within 60s sets cooldown; >60s trips breaker permanently
        near_date = format_datetime(now_utc[0] + timedelta(seconds=15), usegmt=True)
        breaker.record_outcome("https://date.example.com", retry_after_sec=near_date)
        with self.assertRaises(BookGuardError) as ctx_dt_cd:
            breaker.check_before_fetch("https://date.example.com")
        self.assertEqual(ctx_dt_cd.exception.code, ORIGIN_COURTESY_TRIPPED)
        now_mono[0] += 16.0
        breaker.check_before_fetch("https://date.example.com")

        far_date = format_datetime(now_utc[0] + timedelta(seconds=120), usegmt=True)
        with self.assertRaises(BookGuardError) as ctx_dt_trip:
            breaker.record_outcome("https://date.example.com", retry_after_sec=far_date)
        self.assertEqual(ctx_dt_trip.exception.code, ORIGIN_COURTESY_TRIPPED)

        # +inf and huge numeric Retry-After strings (P1-1 R2) trip cleanly with ORIGIN_COURTESY_TRIPPED
        for huge_retry in (float("inf"), "9" * 400, "9" * 5000):
            breaker_huge = OriginCourtesyBreaker()
            with self.assertRaises(BookGuardError, msg=repr(huge_retry)[:24]) as ctx_inf:
                breaker_huge.record_outcome("https://inf.example.com", retry_after_sec=huge_retry)
            self.assertEqual(ctx_inf.exception.code, ORIGIN_COURTESY_TRIPPED)
            with self.assertRaises(BookGuardError) as ctx_inf2:
                breaker_huge.check_before_fetch("https://inf.example.com")
            self.assertEqual(ctx_inf2.exception.code, ORIGIN_COURTESY_TRIPPED)
        # Leading-zero small numeric Retry-After does not false-trip
        breaker_zeros = OriginCourtesyBreaker(clock=lambda: 100.0)
        breaker_zeros.record_outcome("https://zeros.example.com", retry_after_sec=("0" * 30) + "5")

        # Caller errors (bool, NaN, negative) raise BOOK_LEASE_INVALID without tripping
        for bad_retry in (float("nan"), float("-inf"), -1.0, True, "not-a-date"):
            with self.assertRaises(BookGuardError, msg=repr(bad_retry)) as ctx_bad:
                OriginCourtesyBreaker().record_outcome("https://docs.example.com", retry_after_sec=bad_retry)  # type: ignore[arg-type]
            self.assertEqual(ctx_bad.exception.code, BOOK_LEASE_INVALID)

        # Consecutive refusals + canonical alias + stays tripped
        breaker.record_outcome("https://docs.example.com", refused=True)
        with self.assertRaises(BookGuardError) as ctx:
            breaker.record_outcome("https://DOCS.EXAMPLE.COM:443", refused=True)
        self.assertEqual(ctx.exception.code, ORIGIN_COURTESY_TRIPPED)
        with self.assertRaises(BookGuardError):
            breaker.check_before_fetch("https://docs.example.com")
        with self.assertRaises(BookGuardError):
            breaker.record_outcome("https://docs.example.com", refused=False)

        # _tripped capacity cap fails closed
        tiny_breaker = OriginCourtesyBreaker(max_refusals=1, max_tripped_origins=1)
        with self.assertRaises(BookGuardError):
            tiny_breaker.record_outcome("https://one.example.com", refused=True)
        with self.assertRaises(BookGuardError) as ctx_full:
            tiny_breaker.check_before_fetch("https://two.example.com")
        self.assertEqual(ctx_full.exception.code, ORIGIN_COURTESY_TRIPPED)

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

        # P1-9: MCP bridge frame validation (non-contiguous memoryview, UTF-8, depth <=64, dict root, embedded collection, surrogates/ws)
        ok = validate_mcp_bridge_frame(
            b'{"method":"search","params":{"collection":"Docs"}}',
            expected_collection="Docs",
            echoed_collection="Docs",
        )
        self.assertTrue(ok["ok"])
        ok_mv = validate_mcp_bridge_frame(memoryview(b'{"method":"ping"}'))
        self.assertTrue(ok_mv["ok"])
        ok_res = validate_mcp_bridge_frame(
            b'{"result":{"collection":"Docs","hits":[]}}',
            is_query=False,
            expected_collection="Docs",
            echoed_collection="Docs",
        )
        self.assertTrue(ok_res["ok"])

        released_mv = memoryview(b'{"method":"ping"}')
        released_mv.release()

        for bad_frame_kwargs in (
            {"payload_bytes": b"x" * (MAX_MCP_QUERY_BYTES + 1), "is_query": True},
            {"payload_bytes": b"{}", "expected_collection": "Docs", "echoed_collection": None},
            {"payload_bytes": "{}", "is_query": True},
            {"payload_bytes": b"", "is_query": True},
            {"payload_bytes": b"{}", "is_query": 1},
            {"payload_bytes": memoryview(b'{"a":1}')[::2]},
            {"payload_bytes": released_mv},
            {"payload_bytes": b"\xff\xfe"},
            {"payload_bytes": b"[]"},
            {"payload_bytes": b'{"a":' * 70 + b"1" + b"}" * 70},
            {"payload_bytes": b'{"collection":"Evil"}', "expected_collection": "Docs", "echoed_collection": "Docs"},
            {"payload_bytes": b'{"params":{"collection":"Evil"}}', "expected_collection": "Docs", "echoed_collection": "Docs"},
            {"payload_bytes": b'{"result":{"collection":"Evil"}}', "is_query": False, "expected_collection": "Docs", "echoed_collection": "Docs"},
            {"payload_bytes": b"{}", "expected_collection": " Docs ", "echoed_collection": " Docs "},
            {"payload_bytes": b"{}", "expected_collection": "Docs\ud800", "echoed_collection": "Docs\ud800"},
            {"payload_bytes": b"{}", "expected_collection": "Docs\n", "echoed_collection": "Docs\n"},
        ):
            with self.assertRaises(BookGuardError, msg=repr(bad_frame_kwargs)) as ctx_mcp:
                validate_mcp_bridge_frame(**bad_frame_kwargs)  # type: ignore[arg-type]
            self.assertEqual(ctx_mcp.exception.code, MCP_BRIDGE_PROTOCOL_ERROR)
        self.assertEqual(MAX_MCP_RESPONSE_BYTES, 64 * 1024 * 1024)


if __name__ == "__main__":
    unittest.main()
