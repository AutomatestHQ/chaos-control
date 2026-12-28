# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from pathlib import Path
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core import grounded_ui_span_and_key_isolation_guard as guard


class TestGroundedUiSpanAndKeyIsolationGuard(unittest.TestCase):
    def test_key_isolation_openai_vs_local_and_ollama_stop(self) -> None:
        self.assertEqual(guard.MAX_APPROVALS, 1)
        env = {
            "GEMINI_API_KEY": "secret-g",
            "openai_api_key": "secret-o",
            "LANGEXTRACT_API_KEY": "secret-l",
            "PATH": "/usr/bin",
        }
        local_llama = guard.sanitize_provider_dispatch(
            "http://127.0.0.1:18080/v1/chat/completions",
            env,
            {"model": "Qwen4-35B-A3B", "max_output_tokens": 512, "max_workers": 8},
            provider_kind="openai_compat",
        )
        self.assertTrue(local_llama["local_endpoint"])
        self.assertEqual(local_llama["max_approvals"], 1)
        self.assertEqual(local_llama["env"], {"PATH": "/usr/bin"})
        self.assertEqual(local_llama["payload"]["max_tokens"], 512)
        self.assertNotIn("max_workers", local_llama["payload"])
        self.assertIn("GEMINI_API_KEY", env)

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
            {"model": "o4-mini", "max_output_tokens": 128},
            provider_kind="openai_compat",
        )
        self.assertEqual(http_oai["payload"]["max_tokens"], 128)
        self.assertNotIn("max_completion_tokens", http_oai["payload"])

        ollama = guard.sanitize_provider_dispatch(
            "http://localhost:11434/api/generate",
            env,
            {"model": "qwen3:8b", "stop": "</json>", "max_output_tokens": 256},
            provider_kind="ollama",
        )
        self.assertEqual(ollama["payload"]["options"]["stop"], ["</json>"])
        self.assertEqual(ollama["payload"]["options"]["num_predict"], 256)

        ollama_list = guard.sanitize_provider_dispatch(
            "http://localhost.:11434/api/generate",
            env,
            {"model": "qwen3:8b", "stop": ["END", "STOP"], "options": {"temperature": 0}},
            provider_kind="ollama",
        )
        self.assertTrue(ollama_list["local_endpoint"])
        self.assertEqual(ollama_list["payload"]["options"], {"temperature": 0, "stop": ["END", "STOP"]})

        for url in (
            "http://[::1]:18080/v1",
            "http://[::ffff:127.0.0.1]:18080/v1",
            "http://0.0.0.0:18080/v1",
            "http://10.0.0.5:18080/v1",
            "http://127.1:18080/v1",
            "http://2130706433:18080/v1",
            "http://0x7f000001:18080/v1",
            "http://box.local:18080/v1",
            "http://box.lan:18080/v1",
        ):
            with self.subTest(url=url):
                self.assertTrue(guard.is_local_or_private_endpoint(url))

        for bad_url in ("ftp://127.0.0.1:21", "http://127.0.0.1\\@evil.example", "not-a-url"):
            with self.subTest(bad_url=bad_url), self.assertRaises(ValueError):
                guard.is_local_or_private_endpoint(bad_url)

        for truthy_fetch in (True, "true", 1):
            with self.subTest(fetch_urls=truthy_fetch), self.assertRaises(PermissionError):
                guard.sanitize_provider_dispatch("http://localhost:11434", env, {"fetch_urls": truthy_fetch})

        for bad_tok in (True, 0, -5, "100"):
            with self.subTest(bad_tok=bad_tok), self.assertRaises(ValueError):
                guard.sanitize_provider_dispatch("http://localhost:18080", env, {"max_output_tokens": bad_tok})

        with self.assertRaises(ValueError):
            guard.sanitize_provider_dispatch("http://localhost:11434", env, {"stop": [123]}, provider_kind="ollama")
        with self.assertRaises(ValueError):
            guard.sanitize_provider_dispatch("http://localhost:11434", env, {"options": "bad", "stop": "x"}, provider_kind="ollama")

    def test_yaml_alias_cycle_and_ui_observation_grounding(self) -> None:
        guard.assert_no_yaml_aliases_or_cycles("url: https://example.com/?a=1&b=2\nmath: 2*3")
        for bad_yaml in (
            "defaults: & base\nitem: *base",
            "defaults: &base\n  x: 1\nitem: *base",
            "items: [*a]",
            "items: [1,*a]",
            "merge: {<<: *x}",
            "hidden: *\u200balias",
        ):
            with self.subTest(bad_yaml=bad_yaml), self.assertRaises(ValueError):
                guard.assert_no_yaml_aliases_or_cycles(bad_yaml)

        cyc: dict[str, object] = {}
        cyc["self"] = cyc
        with self.assertRaises(ValueError):
            guard.assert_no_yaml_aliases_or_cycles("clean: true", cyc)

        dag: object = [1]
        for _ in range(18):
            dag = [dag, dag]
        with self.assertRaises(ValueError):
            guard.assert_no_yaml_aliases_or_cycles("clean: true", dag)

        nodes = [
            {"node_id": "@n1", "package": "com.vault.secret", "text": "OTP 482910"},
            {"node_id": "@n2", "package": "org.automatest.app", "text": "Deploy Release v4.0.3"},
            {"node_id": "@n3", "package": "org.automatest.app", "text": "   ", "ocr_text": "Confirm Audit"},
            {"node_id": "@n4", "package": "org.automatest.app", "masked": True, "text": "Hidden PIN"},
            {"node_id": "@notvalid", "package": "org.automatest.app", "text": "Bad Node"},
        ]
        res = guard.ground_ui_observation_targets(
            nodes,
            [
                {"intent": "tap", "text": "Deploy Release v4.0.3"},
                {"intent": "tap", "text": "Confirm Audit"},
                {"intent": "tap", "text": "OTP 482910"},
                {"intent": "tap", "text": "Hidden PIN"},
                {"intent": "tap", "text": "Bad Node"},
                {"intent": "tap", "text": "Deploy Release v4.0.3\nConfirm Audit"},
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
            "CROSS_NODE_BOUNDARY",
        ])

        ok_res = guard.ground_ui_observation_targets(
            nodes,
            [{"intent": "tap", "text": "Deploy Release v4.0.3"}],
            excluded_packages=("com.vault.secret",),
        )
        self.assertTrue(ok_res["ok"])

        with self.assertRaises(ValueError):
            guard.ground_ui_observation_targets("bad", [])  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
