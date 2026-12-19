#!/usr/bin/env python3
"""
test_r5_docs_and_release_prep.py - Round 5 Verification Suite:
  - Governance docs, competitor matrix, and draft v4.0.0 release notes exist with valid
    relative Markdown links and zero personal data.
  - Stale v3.1.0 / v3.1.1 headers removed from the 4 refreshed Python modules.
  - Frozen ChaosConfigStore.java migration literal preserved with explanatory comment.
  - core/version.py and AndroidManifest.xml both aligned at 4.0.0 / versionCode=35.
  - scripts/release/build_v4_release_assets.py produces byte-identical tarballs and
    SHA256SUMS.txt across two clean temporary runs with zero forbidden artifacts.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.version import APP_VERSION, APP_VERSION_CODE  # noqa: E402
from scripts.ci import check_zero_pii  # noqa: E402
from scripts.release import build_v4_release_assets as release_builder  # noqa: E402

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")

GOVERNANCE_DOCS: tuple[str, ...] = (
    "SECURITY.md",
    "CONTRIBUTING.md",
    "CHANGELOG.md",
    "CODE_OF_CONDUCT.md",
    "docs/COMPETITOR_MATRIX.md",
    "docs/RELEASE_NOTES_v4.0.0.md",
)

REFRESHED_PYTHON_FILES: tuple[str, ...] = (
    "core/device_registry.py",
    "scripts/chaos_control.py",
    "desktop-agent/chaos_desktop_daemon.py",
    "desktop-agent/install_service.py",
)

EXPECTED_ARCHIVES: tuple[str, ...] = (
    "chaos-control-android-source-v4.0.0.tar.gz",
    "chaos-control-desktop-v4.0.0.tar.gz",
    "chaos-control-relay-v4.0.0.tar.gz",
    "chaos-control-tool-schemas-v4.0.0.tar.gz",
)

FORBIDDEN_TAR_SUFFIXES: tuple[str, ...] = (
    ".apk",
    ".aab",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    ".pem",
    ".key",
    ".pyc",
    ".pyo",
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest().lower()


class Round5DocsAndReleasePrepTests(unittest.TestCase):
    def test_01_governance_docs_exist_and_relative_links_resolve(self) -> None:
        docs_to_check = ("README.md", *GOVERNANCE_DOCS)
        for rel in docs_to_check:
            path = REPO_ROOT / rel
            self.assertTrue(path.is_file(), f"Missing doc: {rel}")
            text = path.read_text(encoding="utf-8")
            self.assertGreater(len(text.strip()), 200, f"Unexpectedly empty doc: {rel}")

            for raw_target in MD_LINK_RE.findall(text):
                target = raw_target.split("#", 1)[0].strip()
                if not target or target.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = (path.parent / target).resolve()
                self.assertTrue(
                    resolved == REPO_ROOT.resolve() or REPO_ROOT.resolve() in resolved.parents,
                    f"Relative link escapes repo root in {rel}: {raw_target}",
                )
                self.assertTrue(resolved.exists(), f"Broken relative link in {rel}: {raw_target}")

            # Verify zero personal emails, hosted relay URLs, or personal home paths
            for em in check_zero_pii.EMAIL_RE.finditer(text):
                self.assertTrue(
                    check_zero_pii._is_allowed_email_domain(em.group(1)),
                    f"Disallowed email in {rel}: {em.group(0)}",
                )
            self.assertIsNone(check_zero_pii.ONRENDER_RE.search(text), f"Hosted URL in {rel}")
            self.assertIsNone(check_zero_pii.PERSONAL_HOME_RE.search(text), f"Personal path in {rel}")
            self.assertIsNone(check_zero_pii.WINDOWS_HOME_RE.search(text), f"Windows path in {rel}")

        # README must link all governance docs, all ADRs, matrix, release notes, and LICENSE
        readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        for expected_link in (
            "SECURITY.md",
            "CONTRIBUTING.md",
            "CHANGELOG.md",
            "CODE_OF_CONDUCT.md",
            "LICENSE",
            "docs/ADR-001-zero-trust-sealed-pairing.md",
            "docs/ADR-002-v3-multidevice-zero-popup-self-learning.md",
            "docs/ADR-003-single-upfront-approval-law.md",
            "docs/ADR-004-v3-2-full-autonomy-cleanroom-parity.md",
            "docs/ADR-005-two-gate-approval-and-byok-providers.md",
            "docs/COMPETITOR_MATRIX.md",
            "docs/RELEASE_NOTES_v4.0.0.md",
        ):
            self.assertIn(f"({expected_link})", readme)

        # SECURITY.md and CODE_OF_CONDUCT.md must publish zero emails of any kind
        for rel in ("SECURITY.md", "CODE_OF_CONDUCT.md"):
            self.assertEqual(
                check_zero_pii.EMAIL_RE.findall((REPO_ROOT / rel).read_text(encoding="utf-8")),
                [],
                f"{rel} must not contain email addresses",
            )

    def test_02_stale_docstrings_refreshed_and_frozen_literal_documented(self) -> None:
        stale_re = re.compile(r"\bv?3\.1\.[01]\b")
        for rel in REFRESHED_PYTHON_FILES:
            head = "\n".join((REPO_ROOT / rel).read_text(encoding="utf-8").splitlines()[:35])
            self.assertIsNone(stale_re.search(head), f"Stale v3.1.x header remains in {rel}")

        cfg_java = (
            REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosConfigStore.java"
        ).read_text(encoding="utf-8")
        literal = '"ChaosControl-SealedDefaults-v3.1.1|"'
        self.assertIn(literal, cfg_java)
        idx = cfg_java.index(literal)
        preceding = cfg_java[max(0, idx - 320):idx]
        self.assertIn("FROZEN MIGRATION INVARIANT", preceding)
        self.assertIn("sealed_defaults_sha256", preceding)

    def test_03_version_4_0_0_and_manifest_35_alignment(self) -> None:
        self.assertEqual(APP_VERSION, "4.0.0")
        self.assertEqual(APP_VERSION_CODE, 35)

        manifest = ET.parse(REPO_ROOT / "android-app/src/main/AndroidManifest.xml").getroot()
        self.assertEqual(int(manifest.attrib.get(f"{ANDROID_NS}versionCode", "0")), APP_VERSION_CODE)
        self.assertEqual(manifest.attrib.get(f"{ANDROID_NS}versionName", ""), APP_VERSION)

    def test_04_deterministic_release_assets_and_unsealed_safety(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc_r5_rel_") as td:
            dir_a = Path(td) / "run_a"
            dir_b = Path(td) / "run_b"
            script = REPO_ROOT / "scripts/release/build_v4_release_assets.py"

            for out_dir in (dir_a, dir_b):
                proc = subprocess.run(
                    [sys.executable, str(script), "--output-dir", str(out_dir)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, f"{proc.stdout}\n{proc.stderr}")

            sums_a = (dir_a / "SHA256SUMS.txt").read_bytes()
            sums_b = (dir_b / "SHA256SUMS.txt").read_bytes()
            self.assertEqual(sums_a, sums_b, "SHA256SUMS.txt is not byte-deterministic")

            names_a = sorted(p.name for p in dir_a.iterdir())
            names_b = sorted(p.name for p in dir_b.iterdir())
            expected_names = sorted((*EXPECTED_ARCHIVES, "SHA256SUMS.txt"))
            self.assertEqual(names_a, expected_names)
            self.assertEqual(names_b, expected_names)

            parsed_sums: dict[str, str] = {}
            for line in sums_a.decode("utf-8").splitlines():
                digest, fname = line.split("  ", 1)
                parsed_sums[fname] = digest
            self.assertEqual(sorted(parsed_sums.keys()), sorted(EXPECTED_ARCHIVES))

            for arc_name in EXPECTED_ARCHIVES:
                raw_a = (dir_a / arc_name).read_bytes()
                raw_b = (dir_b / arc_name).read_bytes()
                self.assertEqual(raw_a, raw_b, f"Archive not byte-identical: {arc_name}")
                self.assertEqual(_sha256_bytes(raw_a), parsed_sums[arc_name])

                with tarfile.open(dir_a / arc_name, mode="r:gz") as tf:
                    members = tf.getmembers()
                    self.assertGreater(len(members), 0)
                    member_names = [m.name for m in members]
                    for m in members:
                        self.assertFalse(m.issym() or m.islnk(), f"Symlink in {arc_name}: {m.name}")
                        self.assertEqual(m.uid, 0)
                        self.assertEqual(m.gid, 0)
                        self.assertEqual(m.mtime, release_builder.DEFAULT_SOURCE_DATE_EPOCH)
                        low = m.name.lower()
                        self.assertNotIn("__pycache__", low, f"__pycache__ in {arc_name}: {m.name}")
                        self.assertFalse(low.endswith(FORBIDDEN_TAR_SUFFIXES), f"Forbidden file: {m.name}")
                        self.assertNotEqual(Path(m.name).name.lower(), ".env", f".env in {arc_name}")

                    if "tool-schemas" in arc_name:
                        expected_json = {
                            f"chaos-control-tool-schemas-v4.0.0/{fn}"
                            for fn in ("gemini.json", "mcp.json", "openai.json", "openapi-3.1.json")
                        }
                        self.assertTrue(expected_json.issubset(set(member_names)))
                    elif "android-source" in arc_name:
                        sealed_member = next(
                            m for m in members if m.name.endswith("/SealedConfig.java")
                        )
                        ef = tf.extractfile(sealed_member)
                        assert ef is not None
                        sealed_txt = ef.read().decode("utf-8")
                        self.assertIn("SEALED_MODE = false", sealed_txt)
                        self.assertNotIn("SEALED_MODE = true", sealed_txt)
                    elif "relay" in arc_name:
                        self.assertTrue(any(n.endswith("/Dockerfile") for n in member_names))
                        self.assertTrue(any(n.endswith("/render.yaml") for n in member_names))
                        self.assertTrue(any(n.endswith("/chaos_control_relay.py") for n in member_names))

            # Negative check: sealed Android copy must fail closed
            fake_android = Path(td) / "sealed_android"
            shutil.copytree(REPO_ROOT / "android-app", fake_android)
            sealed_cfg = fake_android / "src/main/java/org/automatest/chaoscontrol/SealedConfig.java"
            sealed_cfg.write_text(
                sealed_cfg.read_text(encoding="utf-8").replace(
                    "SEALED_MODE = false", "SEALED_MODE = true"
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "SEALED_MODE = true"):
                release_builder._verify_android_unsealed(fake_android)


if __name__ == "__main__":
    unittest.main()
