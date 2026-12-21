#!/usr/bin/env python3
"""Validation gates for the portable skills/chaos-control/ package (#19) and Turn 5 perf/security."""

from __future__ import annotations

import importlib.util
import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from security import chaos_crypto as cc  # noqa: E402

SKILL_DIR = REPO_ROOT / "skills" / "chaos-control"
ALLOWED_EXTENSIONS = frozenset({".md", ".json", ".py", ".sh"})
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
SECRET_RES = (
    re.compile(r"\b(?:ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\bGOCSPX-[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?:/home/|/media/|/Users/)[A-Za-z0-9._-]+"),
    re.compile(r"(?i)(?:[A-Za-z]:)?\\+Users\\+[A-Za-z0-9._-]+"),
)


def _parse_frontmatter(text: str) -> dict[str, str]:
    lines = text.splitlines()
    if len(lines) < 4 or lines[0] != "---":
        raise AssertionError("SKILL.md missing opening YAML frontmatter delimiter")
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx] == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise AssertionError("SKILL.md missing closing YAML frontmatter delimiter")
    raw_block = "\n".join(lines[1:end_idx])
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(raw_block)
        assert isinstance(loaded, dict)
        return loaded
    except ImportError:
        out: dict[str, str] = {}
        for line in lines[1:end_idx]:
            if not line.strip():
                continue
            m = re.fullmatch(r'([a-z_]+): "([^"]*)"', line)
            if not m:
                raise AssertionError(f"Frontmatter line not strictly double-quoted: {line!r}")
            out[m.group(1)] = m.group(2)
        return out


class PortableSkillPackageTests(unittest.TestCase):
    def test_skill_package_portability_links_and_hygiene(self) -> None:
        self.assertTrue(SKILL_DIR.is_dir(), "skills/chaos-control/ must exist")
        self.assertFalse(SKILL_DIR.is_symlink(), "skills/chaos-control/ must not be a symlink")
        all_entries = list(SKILL_DIR.rglob("*"))
        for entry in all_entries:
            self.assertFalse(entry.is_symlink(), f"Symlink disallowed in skill package: {entry}")
        files = [p for p in all_entries if p.is_file()]
        self.assertGreaterEqual(len(files), 2)
        self.assertLessEqual(len(files), 90)

        for p in files:
            self.assertFalse(p.name.startswith("."), f"Hidden dotfile disallowed: {p}")
            self.assertIn(p.suffix, ALLOWED_EXTENSIONS, f"Disallowed extension: {p}")
            content = p.read_text(encoding="utf-8")
            for pat in SECRET_RES:
                self.assertIsNone(pat.search(content), f"Secret/local path pattern matched in {p}")
            if p.suffix == ".md":
                for raw_target in LINK_RE.findall(content):
                    target = raw_target.split("#", 1)[0].strip()
                    if not target or target.startswith(("http://", "https://", "mailto:")):
                        continue
                    resolved = (p.parent / target).resolve()
                    self.assertTrue(
                        resolved == SKILL_DIR.resolve() or SKILL_DIR.resolve() in resolved.parents,
                        f"Link escapes skills/chaos-control/: {raw_target}",
                    )
                    self.assertTrue(resolved.exists(), f"Broken relative link in {p}: {raw_target}")

        skill_md = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
        fm_lines = skill_md.splitlines()
        self.assertTrue(fm_lines[1].startswith('name: "') and fm_lines[1].endswith('"'))
        self.assertTrue(fm_lines[2].startswith('description: "') and fm_lines[2].endswith('"'))
        self.assertTrue(fm_lines[3].startswith('license: "') and fm_lines[3].endswith('"'))
        fm = _parse_frontmatter(skill_md)
        self.assertEqual(fm["name"], "chaos-control")
        self.assertEqual(fm["license"], "MIT")
        self.assertIn("MAX_APPROVALS = 1", fm["description"])
        ref_md = (SKILL_DIR / "references" / "chaos-control-multidevice-v3.md").read_text(encoding="utf-8")
        self.assertIn("SPDX-License-Identifier: MIT", ref_md)
        self.assertIn("stop_bg_on_complete", skill_md)
        self.assertIn("skip_and_record", skill_md)
        self.assertIn("unexpected_findings", skill_md)
        self.assertIn("ADR-005", skill_md)
        self.assertIn("MAX_DISCOVERY_GATE_APPROVALS = 1", skill_md)
        self.assertIn("MAX_EXECUTION_GATE_APPROVALS = 1", skill_md)
        self.assertIn("TOTAL_CAMPAIGN_APPROVALS_MAX = 2", skill_md)
        self.assertIn("MID_RUN_APPROVALS_ALLOWED = 0", skill_md)
        self.assertIn("POST_RUN_APPROVALS_ALLOWED = 0", skill_md)


class Turn5PerfAndCryptoStrictnessTests(unittest.TestCase):
    def test_ws_chunked_unmask_parity_and_jpeg_none(self) -> None:
        relay_path = REPO_ROOT / "relay-server" / "chaos_control_relay.py"
        spec = importlib.util.spec_from_file_location("t5_relay_mod", relay_path)
        assert spec is not None and spec.loader is not None
        relay_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(relay_mod)

        mask = b"\x37\xfa\x21\x3d"
        for size in (0, 1, 3, 4, 5, 17, 262_144, 262_147, 524_293):
            plain = bytes((i * 31 + 7) & 0xFF for i in range(size))
            masked = bytes(b ^ mask[i & 3] for i, b in enumerate(plain))
            self.assertEqual(relay_mod._unmask_ws_payload(masked, mask), plain)

        with self.assertRaises(ValueError):
            relay_mod._unmask_ws_payload(b"abcd", b"\x00\x01")
        with self.assertRaises(ValueError):
            relay_mod._unmask_ws_payload(b"abcd", mask, chunk_size=3)
        with self.assertRaises(ValueError):
            relay_mod._unmask_ws_payload(b"abcd", mask, chunk_size=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            relay_mod._unmask_ws_payload(b"abcd", mask, chunk_size=4.0)  # type: ignore[arg-type]
        self.assertFalse(relay_mod._safe_digest_equal("\ud800", "a"))
        self.assertFalse(relay_mod._safe_digest_equal("a", "\ud800"))
        self.assertIsInstance(
            relay_mod._build_canonical_aad_v2_stdlib(
                v=2, alg="ECDSA-P256+AES-256-GCM", kid="k", owner_hash="h",
                session_id="\ud800", task_id="t", issued_at_ms=1, expires_at_ms=2, seq=1, nonce_b64="n",
            ),
            bytes,
        )
        with self.assertRaisesRegex(ValueError, "ENVELOPE_MALFORMED"):
            relay_mod._build_canonical_aad_v3_stdlib(
                v=3, alg="ECDSA-P256+AES-256-GCM", kid="k", owner_hash="h",
                target_nickname="\ud800", target_slot="mobile", target_device_spki_sha256="a" * 64,
                batch_preauthorized=False, steps_sha256="b" * 64, session_id="s", task_id="t",
                issued_at_ms=1, expires_at_ms=2, seq=1, nonce_b64="n",
            )

        self.assertEqual(relay_mod._redact_large_fields({"jpeg_base64": None}), {"jpeg_base64": None})
        self.assertEqual(
            relay_mod._redact_large_fields({"jpeg_base64": "abcd"}),
            {"jpeg_base64": "<omitted 4 base64 chars>"},
        )

    def test_crypto_safe_digest_eq_and_non_bool_seq(self) -> None:
        self.assertTrue(cc._safe_digest_eq("abc", "abc"))
        self.assertFalse(cc._safe_digest_eq("é" * 64, "a" * 64))
        self.assertFalse(cc._safe_digest_eq("\ud800", "a"))
        self.assertFalse(cc._safe_digest_eq("a", "\ud800"))
        # v2 AAD uses ensure_ascii=True so lone surrogates serialize cleanly; v3 uses ensure_ascii=False.
        self.assertIsInstance(
            cc._build_canonical_aad(
                v=2, alg="ECDSA-P256+AES-256-GCM", kid="k", owner_hash="h",
                session_id="\ud800", task_id="t", issued_at_ms=1, expires_at_ms=2, seq=1, nonce_b64="n",
            ),
            bytes,
        )
        with self.assertRaises(cc.ChaosSecurityError) as ctx3:
            cc._build_canonical_aad_v3(
                v=3, alg="ECDSA-P256+AES-256-GCM", kid="k", owner_hash="h",
                target_nickname="\ud800", target_slot="mobile", target_device_spki_sha256="a" * 64,
                batch_preauthorized=False, steps_sha256="b" * 64, session_id="s", task_id="t",
                issued_at_ms=1, expires_at_ms=2, seq=1, nonce_b64="n",
            )
        self.assertEqual(ctx3.exception.code, "ENVELOPE_MALFORMED")
        self.assertTrue(any(p.search("AIza" + "A" * 35) for p in SECRET_RES))
        self.assertTrue(any(p.search("GOCSPX-" + "B" * 24) for p in SECRET_RES))
        self.assertTrue(any(p.search("xoxb-1234567890-abc") for p in SECRET_RES))
        self.assertTrue(any(p.search(r"C:\Users\alice\doc.txt") for p in SECRET_RES))
        self.assertTrue(any(p.search(r"C:\users\bob\doc.txt") for p in SECRET_RES))
        self.assertFalse(cc._safe_digest_eq(None, "a"))
        self.assertFalse(cc._safe_digest_eq(123, "123"))
        with self.assertRaises(ValueError):
            cc._require_non_bool_int(True, "seq")
        with self.assertRaises(ValueError):
            cc._require_non_negative_int(-1, "seq")
        self.assertEqual(cc._require_non_negative_int(0, "seq"), 0)

    def test_ci_has_no_duplicate_test_commands(self) -> None:
        ci_text = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("-W error::SyntaxWarning -m unittest discover -s relay-server/tests -v", ci_text)
        self.assertIn("python3 scripts/ci/run_unittest_parallel.py -s tests -v", ci_text)
        runner = (REPO_ROOT / "scripts" / "ci" / "run_unittest_parallel.py").read_text(encoding="utf-8")
        self.assertIn("-W", runner)
        self.assertIn("error::SyntaxWarning", runner)
        self.assertIn("unittest", runner)
        self.assertNotIn("python3 -m unittest tests/test_v3_1_device_management.py", ci_text)
        self.assertNotIn("python3 -m unittest tests/test_v3_2_autonomy_program.py", ci_text)


if __name__ == "__main__":
    unittest.main()
