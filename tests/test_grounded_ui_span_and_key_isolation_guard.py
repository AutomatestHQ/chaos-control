# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from collections import deque
from pathlib import Path
import sys
from types import MappingProxyType
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core import grounded_ui_span_and_key_isolation_guard as guard


class _SlottedNode:
    __slots__ = ("child",)

    def __init__(self) -> None:
        self.child: object = None


class TestGroundedUiSpanAndKeyIsolationGuard(unittest.TestCase):
    def test_key_isolation_openai_vs_local_and_ollama_stop(self) -> None:
        self.assertEqual(guard.MAX_APPROVALS, 1)
        self.assertEqual(guard.MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(guard.POST_RUN_APPROVALS_ALLOWED, 0)
        env = {
            "GEMINI_API_KEY": "secret-g",
            "openai_api_key": "secret-o",
            "LANGEXTRACT_API_KEY": "secret-l",
            "HF_TOKEN": "secret-hf",
            b"OPENAI_API_KEY": "secret-b",
            "PATH": "/usr/bin",
        }
        orig_opts = {"temperature": 0, "nested": ["a"]}
        local_llama = guard.sanitize_provider_dispatch(
            "http://127.0.0.1:18080/v1/chat/completions",
            env,
            {"model": "Qwen4-35B-A3B", "max_output_tokens": 512, "max_completion_tokens": 999, "max_workers": 8, "options": orig_opts},
            provider_kind="openai_compat",
        )
        self.assertTrue(local_llama["local_endpoint"])
        self.assertEqual(local_llama["max_approvals"], 1)
        self.assertEqual(local_llama["env"], {"PATH": "/usr/bin"})
        self.assertEqual(local_llama["payload"]["max_tokens"], 512)
        self.assertNotIn("max_completion_tokens", local_llama["payload"])
        self.assertNotIn("max_workers", local_llama["payload"])
        local_llama["payload"]["options"]["nested"].append("b")
        self.assertEqual(orig_opts["nested"], ["a"])

        cloud_oai = guard.sanitize_provider_dispatch(
            "https://us.api.openai.com/v1/chat/completions",
            env,
            {"model": "o4-mini", "max_output_tokens": 1024},
            provider_kind="openai_compat",
        )
        self.assertFalse(cloud_oai["local_endpoint"])
        self.assertIn("openai_api_key", cloud_oai["env"])
        self.assertEqual(cloud_oai["payload"]["max_completion_tokens"], 1024)

        http_oai = guard.sanitize_provider_dispatch(
            "http://api.openai.com/v1/chat/completions",
            env,
            {"model": "o4-mini", "max_output_tokens": 128, "MAX_COMPLETION_TOKENS": 500},
            provider_kind="openai_compat",
        )
        self.assertEqual(http_oai["payload"]["max_tokens"], 128)
        self.assertNotIn("max_completion_tokens", http_oai["payload"])
        self.assertNotIn("MAX_COMPLETION_TOKENS", http_oai["payload"])
        self.assertEqual(http_oai["env"], {"PATH": "/usr/bin"})

        ollama = guard.sanitize_provider_dispatch(
            "http://localhost:11434/api/generate",
            env,
            {"model": "qwen3:8b", "STOP": "</json>", "max_output_tokens": 256, "max_completion_tokens": 999},
            provider_kind="ollama",
        )
        self.assertEqual(ollama["payload"]["options"]["stop"], ["</json>"])
        self.assertEqual(ollama["payload"]["options"]["num_predict"], 256)
        self.assertNotIn("STOP", ollama["payload"])
        self.assertNotIn("max_completion_tokens", ollama["payload"])

        ollama_list = guard.sanitize_provider_dispatch(
            "http://localhost.:11434/api/generate",
            env,
            {"model": "qwen3:8b", "stop": ["END", "STOP"], "options": {"temperature": 0}},
            provider_kind="ollama",
        )
        self.assertTrue(ollama_list["local_endpoint"])
        self.assertEqual(ollama_list["payload"]["options"], {"temperature": 0, "stop": ["END", "STOP"]})

        self.assertFalse(guard.is_official_openai_host("https://.api.openai.com/v1/chat/completions"))
        self.assertFalse(guard.is_official_openai_host("https://api.openai.com../v1/chat/completions"))
        self.assertFalse(guard.is_official_openai_host("https://user:pass" + "@api.openai.com/v1/chat/completions"))
        self.assertFalse(guard.is_official_openai_host("https://api.openai.com:99999/v1/chat/completions"))
        self.assertFalse(guard.is_official_openai_host("https://api.openai.com:8443/v1/chat/completions"))
        self.assertTrue(guard.is_official_openai_host("https://api.openai.com./v1/chat/completions"))
        self.assertTrue(guard.is_official_openai_host("https://api.openai.com:443/v1/chat/completions"))

        for url in (
            "http://[::1]:18080/v1",
            "http://[::ffff:127.0.0.1]:18080/v1",
            "http://[64:ff9b::127.0.0.1]:18080/v1",
            "http://[::127.0.0.1]:18080/v1",
            "http://[::ffff:0:127.0.0.1]:18080/v1",
            "http://[fe80::1%eth0]:18080/v1",
            "http://100.64.0.1:18080/v1",
            "http://[::ffff:100.64.0.1]:18080/v1",
            "http://0.0.0.0:18080/v1",
            "http://10.0.0.5:18080/v1",
            "http://127.1:18080/v1",
            "http://2130706433:18080/v1",
            "http://0x7f000001:18080/v1",
            "http://box.local:18080/v1",
            "http://box.lan:18080/v1",
            "http://metadata.internal/v1",
            "http://box.home.arpa:18080/v1",
            "http://box.localdomain:18080/v1",
            "http://localhost6:18080/v1",
            "http://ip6-loopback:18080/v1",
            "http://168.63.129.16/v1",
            "http://100.100.100.200/v1",
            "http://224.0.0.1:18080/v1",
        ):
            with self.subTest(url=url):
                self.assertTrue(guard.is_local_or_private_endpoint(url))

        self.assertFalse(guard.is_local_or_private_endpoint("https://[::ffff:8.8.8.8]/v1"))

        for bad_url in (
            "ftp://127.0.0.1:21",
            "http://127.0.0.1\\@evil.example",
            "http://%31%32%37.0.0.1:18080/v1",
            "http://local%68ost:18080/v1",
            "http://１２７.０.０.１:18080/v1",
            "http://localhost。:18080/v1",
            "http://api.openai.com:99999/v1",
            "http://user:pass@localhost:18080/v1",
            "not-a-url",
        ):
            with self.subTest(bad_url=bad_url), self.assertRaises(ValueError):
                guard.is_local_or_private_endpoint(bad_url)

        for bad_payload in (
            {"fetch_urls": True},
            {" fetch_urls ": True},
            {"fetch_urls": "true"},
            {"options": {"fetch_urls": 1}},
        ):
            with self.subTest(bad_payload=bad_payload), self.assertRaises(PermissionError):
                guard.sanitize_provider_dispatch("http://localhost:11434", env, bad_payload)

        for bad_tok in (True, 0, -5, "100"):
            with self.subTest(bad_tok=bad_tok), self.assertRaises(ValueError):
                guard.sanitize_provider_dispatch("http://localhost:18080", env, {"max_output_tokens": bad_tok})

        with self.assertRaises(ValueError):
            guard.sanitize_provider_dispatch("http://localhost:18080", env, {"max_output_tokens": 100, "MAX_OUTPUT_TOKENS": -5})
        with self.assertRaises(ValueError):
            guard.sanitize_provider_dispatch("http://localhost:11434", env, {"stop": [123]}, provider_kind="ollama")
        with self.assertRaises(ValueError):
            guard.sanitize_provider_dispatch("http://localhost:11434", env, {"options": "bad", "stop": "x"}, provider_kind="ollama")
        with self.assertRaises(ValueError):
            guard.sanitize_provider_dispatch("http://localhost:11434", env, {"options": {"num_predict": -1}}, provider_kind="ollama")
        with self.assertRaises(ValueError):
            guard.sanitize_provider_dispatch("http://localhost:11434", env, {"options": {"stop": 123}}, provider_kind="ollama")

    def test_yaml_alias_cycle_and_ui_observation_grounding(self) -> None:
        for ok_yaml in (
            "url: https://example.com/?a=1&b=2\nmath: 2*3",
            "title: Tom &amp; Jerry",
            "note: *important*",
            "# note *ref",
            "url: https://example.com/:&foo",
        ):
            with self.subTest(ok_yaml=ok_yaml):
                guard.assert_no_yaml_aliases_or_cycles(ok_yaml)

        for bad_yaml in (
            "defaults: & base\nitem: *base",
            "defaults: &base\n  x: 1\nitem: *base",
            "items: [*a]",
            "items: [1,*a]",
            "merge: {<<: *x}",
            "hidden: *\u200balias",
            "a: &$x\nb: *$x",
            "a: &!x\nb: *!x",
            "a: &é\nb: *é",
            "a: &~x\nb: *~x",
            '!!merge "<<": *$x',
            "tag:yaml.org,2002:merge",
            "merge: { !<tag:yaml.org,2002:merge> \"<<\": 1 }",
            "items: \uff0aanchor",
            "<< # comment\n: x",
            b"item: *base",
        ):
            with self.subTest(bad_yaml=bad_yaml), self.assertRaises(ValueError):
                guard.assert_no_yaml_aliases_or_cycles(bad_yaml)

        cyc: dict[str, object] = {}
        cyc["self"] = cyc
        with self.assertRaises(ValueError):
            guard.assert_no_yaml_aliases_or_cycles("clean: true", cyc)

        d: deque[object] = deque()
        d.append(d)
        with self.assertRaises(ValueError):
            guard.assert_no_yaml_aliases_or_cycles("clean: true", d)

        m: dict[str, object] = {}
        m["proxy"] = MappingProxyType(m)
        with self.assertRaises(ValueError):
            guard.assert_no_yaml_aliases_or_cycles("clean: true", m)

        sl = _SlottedNode()
        sl.child = sl
        with self.assertRaises(ValueError):
            guard.assert_no_yaml_aliases_or_cycles("clean: true", sl)

        dag: object = [1]
        for _ in range(18):
            dag = [dag, dag]
        with self.assertRaises(ValueError):
            guard.assert_no_yaml_aliases_or_cycles("clean: true", dag)

        nodes = [
            {"node_id": "@n1", "package": "com.vault.secret", "text": "OTP 482910"},
            {"node_id": "@n10", "package": "com.vault.secret\u200b", "text": "ZwspSecret"},
            {"node_id": "@n2", "package": "org.automatest.app", "text": "Deploy Release v4.0.3"},
            {"node_id": "@n3 ", "package": "org.automatest.app", "text": "   ", "ocr_text": "Confirm Audit"},
            {"node_id": "@n4", "package": "org.automatest.app", "masked": True, "text": "Hidden PIN"},
            {"node_id": "@notvalid", "package": "org.automatest.app", "text": "Bad Node"},
            {"node_id": "@n1\u0661", "package": "org.automatest.app", "text": "ArabicDigits"},
            {"node_id": "@n5", "package": ["com.vault.secret"], "text": "BadPkg"},
            {"node_id": "@n6", "package": "org.automatest.app", "text": 123},
        ]
        res = guard.ground_ui_observation_targets(
            nodes,
            [
                {"intent": "tap", "text": "Deploy Release v4.0.3"},
                {"intent": "tap", "text": "Confirm Audit"},
                {"intent": "tap", "text": "OTP 482910"},
                {"intent": "tap", "text": "ZwspSecret"},
                {"intent": "tap", "text": "Hidden PIN"},
                {"intent": "tap", "text": "Bad Node"},
                {"intent": "tap", "text": "ArabicDigits"},
                {"intent": "tap", "text": "BadPkg"},
                {"intent": "tap", "text": "Deploy Release v4.0.3\nConfirm Audit"},
                {"intent": "tap", "text": "Deploy Release v4.0.3"},
                {"intent": "tap", "text": 123},
                "malformed-target",  # type: ignore[list-item]
                {"intent": "tap", "text": "   "},
            ],
            excluded_packages=("com.vault.secret",),
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["max_approvals"], 1)
        self.assertEqual([g["node_id"] for g in res["grounded"]], ["@n2", "@n3"])
        self.assertEqual([g["tier"] for g in res["grounded"]], ["tier1_a11y", "tier2_oculix"])
        self.assertEqual([q["reason"] for q in res["quarantined"]], [
            "UNGROUNDED_UI_SPAN",
            "UNGROUNDED_UI_SPAN",
            "UNGROUNDED_UI_SPAN",
            "UNGROUNDED_UI_SPAN",
            "UNGROUNDED_UI_SPAN",
            "UNGROUNDED_UI_SPAN",
            "CROSS_NODE_BOUNDARY",
            "CROSS_NODE_BOUNDARY",
            "INVALID_TARGET_ENTRY",
        ])

        with self.assertRaises(ValueError):
            guard.ground_ui_observation_targets(nodes, [], excluded_packages=[b"com.vault.secret"])  # type: ignore[list-item]

        exact_pref = guard.ground_ui_observation_targets(
            [
                {"node_id": "@n1", "package": "org.automatest.app", "text": "Do not Confirm"},
                {"node_id": "@n2", "package": "org.automatest.app", "text": "Confirm"},
                {"node_id": "@n3", "text": "NoPkgSecret"},
            ],
            [{"intent": "tap", "text": "Confirm"}, {"intent": "tap", "text": "NoPkgSecret"}],
            excluded_packages=("com.vault.secret",),
        )
        self.assertEqual([g["node_id"] for g in exact_pref["grounded"]], ["@n2"])
        self.assertEqual([q["reason"] for q in exact_pref["quarantined"]], ["UNGROUNDED_UI_SPAN"])

        with self.assertRaises(ValueError):
            guard.ground_ui_observation_targets(
                [
                    {"node_id": "@n1", "text": "A"},
                    {"node_id": "@n1", "text": "B"},
                ],
                [],
            )

        with self.assertRaises(ValueError):
            guard.ground_ui_observation_targets("bad", [])  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
