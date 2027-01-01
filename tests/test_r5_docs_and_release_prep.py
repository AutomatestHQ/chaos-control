#!/usr/bin/env python3
"""
test_r5_docs_and_release_prep.py - Round 5 Verification Suite:
  - Governance docs, competitor matrix, and v4.0.0 release notes exist with valid
    relative Markdown links and zero personal data.
  - Stale v3.1.0 / v3.1.1 headers removed from the 4 refreshed Python modules.
  - Frozen ChaosConfigStore.java migration literal preserved with explanatory comment.
  - core/version.py and AndroidManifest.xml both aligned at 4.0.0 / versionCode=35.
  - scripts/release/build_v4_release_assets.py produces byte-identical tarballs and
    SHA256SUMS.txt across two clean temporary runs with zero forbidden artifacts.
"""

from __future__ import annotations

import hashlib
import json
import os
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
from scripts.ci import check_zero_pii, verify_desktop_bundle  # noqa: E402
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
    f"chaos-control-android-source-v{APP_VERSION}.tar.gz",
    f"chaos-control-desktop-v{APP_VERSION}.tar.gz",
    f"chaos-control-relay-v{APP_VERSION}.tar.gz",
    f"chaos-control-tool-schemas-v{APP_VERSION}.tar.gz",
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
    ".spki.b64",
    ".hex",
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
        self.assertGreaterEqual(tuple(int(x) for x in APP_VERSION.split(".")), (4, 0, 1))
        self.assertGreaterEqual(APP_VERSION_CODE, 36)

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

            meta_a = (dir_a / "RELEASE_META.json").read_bytes()
            meta_b = (dir_b / "RELEASE_META.json").read_bytes()
            self.assertEqual(meta_a, meta_b, "RELEASE_META.json is not byte-deterministic")
            meta = json.loads(meta_a.decode("utf-8"))
            derived_ver = str(meta.get("version", "")).strip()
            self.assertTrue(derived_ver)
            self.assertGreater(int(meta.get("android_version_code", 0)), 0)

            expected_archives = (
                f"chaos-control-desktop-v{derived_ver}.tar.gz",
                f"chaos-control-relay-v{derived_ver}.tar.gz",
                f"chaos-control-android-source-v{derived_ver}.tar.gz",
                f"chaos-control-tool-schemas-v{derived_ver}.tar.gz",
            )
            sbom_name = f"chaos-control-v{derived_ver}.cdx.json"
            names_a = sorted(p.name for p in dir_a.iterdir())
            names_b = sorted(p.name for p in dir_b.iterdir())
            expected_names = sorted((*expected_archives, sbom_name, "RELEASE_META.json", "SHA256SUMS.txt"))
            self.assertEqual(names_a, expected_names)
            self.assertEqual(names_b, expected_names)

            parsed_sums: dict[str, str] = {}
            for line in sums_a.decode("utf-8").splitlines():
                digest, fname = line.split("  ", 1)
                parsed_sums[fname] = digest
            self.assertEqual(sorted(parsed_sums.keys()), sorted((*expected_archives, sbom_name, "RELEASE_META.json")))
            sbom_a = (dir_a / sbom_name).read_bytes()
            sbom_b = (dir_b / sbom_name).read_bytes()
            self.assertEqual(sbom_a, sbom_b, f"{sbom_name} is not byte-deterministic")
            self.assertEqual(_sha256_bytes(sbom_a), parsed_sums[sbom_name])
            sbom_doc = json.loads(sbom_a.decode("utf-8"))
            self.assertEqual(sbom_doc.get("bomFormat"), "CycloneDX")
            self.assertEqual(sbom_doc.get("specVersion"), "1.5")
            self.assertEqual(_sha256_bytes(meta_a), parsed_sums["RELEASE_META.json"])

            for arc_name in expected_archives:
                raw_a = (dir_a / arc_name).read_bytes()
                raw_b = (dir_b / arc_name).read_bytes()
                self.assertEqual(raw_a, raw_b, f"Archive not byte-identical: {arc_name}")
                self.assertEqual(_sha256_bytes(raw_a), parsed_sums[arc_name])
                # Deterministic gzip header: mtime=0 and FNAME flag (0x08) cleared
                self.assertEqual(raw_a[:2], b"\x1f\x8b", f"Invalid gzip magic in {arc_name}")
                self.assertEqual(raw_a[3] & 0x08, 0, f"Gzip FNAME flag set in {arc_name}")
                self.assertEqual(raw_a[4:8], b"\x00\x00\x00\x00", f"Non-zero gzip mtime in {arc_name}")

                with tarfile.open(dir_a / arc_name, mode="r:gz") as tf:
                    members = tf.getmembers()
                    self.assertGreater(len(members), 0)
                    member_names = [m.name for m in members]
                    for m in members:
                        self.assertFalse(m.issym() or m.islnk(), f"Symlink in {arc_name}: {m.name}")
                        self.assertEqual(m.uid, 0)
                        self.assertEqual(m.gid, 0)
                        self.assertEqual(m.uname, "")
                        self.assertEqual(m.gname, "")
                        self.assertIn(m.mode, (0o644, 0o755), f"Unexpected mode {oct(m.mode)} on {m.name}")
                        self.assertEqual(m.mtime, release_builder.DEFAULT_SOURCE_DATE_EPOCH)
                        low = m.name.lower()
                        self.assertNotIn("__pycache__", low, f"__pycache__ in {arc_name}: {m.name}")
                        self.assertFalse(low.endswith(FORBIDDEN_TAR_SUFFIXES), f"Forbidden file: {m.name}")
                        self.assertNotEqual(Path(m.name).name.lower(), ".env", f".env in {arc_name}")

                    if "desktop" in arc_name:
                        extract_root = Path(td) / "extracted_desktop"
                        extract_root.mkdir()
                        for m in members:
                            rel_p = Path(m.name)
                            self.assertFalse(rel_p.is_absolute() or ".." in rel_p.parts)
                            dst = extract_root / rel_p
                            if m.isdir():
                                dst.mkdir(parents=True, exist_ok=True)
                            elif m.isfile():
                                dst.parent.mkdir(parents=True, exist_ok=True)
                                ef = tf.extractfile(m)
                                assert ef is not None
                                dst.write_bytes(ef.read())
                                dst.chmod(m.mode)
                        verified = verify_desktop_bundle.verify_bundle_manifest(
                            extract_root / f"chaos-control-desktop-v{derived_ver}"
                        )
                        self.assertTrue(verified["ok"])
                        self.assertGreater(verified["verified_count"], 0)
                    elif "tool-schemas" in arc_name:
                        expected_json = {
                            f"chaos-control-tool-schemas-v{derived_ver}/{fn}"
                            for fn in ("function-declarations.json", "mcp.json", "openai.json", "openapi-3.1.json")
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

    def test_05_release_builder_and_bundle_negative_security_gates(self) -> None:
        self.assertEqual(
            verify_desktop_bundle.EXCLUDED_DIRS,
            release_builder.EXCLUDED_DIR_NAMES,
        )
        # check_zero_pii audit covers README and all governance docs
        tracked = set(check_zero_pii.list_repo_files(REPO_ROOT))
        for doc in ("README.md", *GOVERNANCE_DOCS):
            self.assertIn(doc, tracked, f"Doc not covered by check_zero_pii.list_repo_files: {doc}")
        self.assertEqual(check_zero_pii.audit_repository(REPO_ROOT), [])

        # Strict SOURCE_DATE_EPOCH validation
        self.assertEqual(release_builder._parse_epoch("0"), 0)
        self.assertEqual(release_builder._parse_epoch(str(2**32 - 1)), 2**32 - 1)
        for bad_epoch in ("1_000", "-0", "٣١٥", 10**20, 2**32, True):
            with self.assertRaises(ValueError, msg=f"Accepted bad epoch: {bad_epoch!r}"):
                release_builder._parse_epoch(bad_epoch)

        # Forbidden artifact / secret / vault names
        for bad_name in (
            "keys/device.spki.b64",
            "registry.json",
            ".env.local",
            ".env.production",
            "mobile_pairing_vault_v2.json",
            "secrets/relay_hmac_secret.hex",
            "desktop_relay_config.json",
            "relay_spki_pins.json",
            "chaos-control-e2ee-vault-v3.json",
            "playbooks/sample.json",
            "owner_identity_lock.json",
        ):
            with self.assertRaises(ValueError, msg=f"Allowed forbidden file: {bad_name}"):
                release_builder._assert_not_forbidden(bad_name)

        with tempfile.TemporaryDirectory(prefix="cc_r5_neg_") as td:
            tmp = Path(td)
            outside = tmp / "outside_target.txt"
            outside.write_text("outside", encoding="utf-8")

            # Fake minimal repo copy for symlink and --output-dir tests
            def _make_fake_repo(name: str) -> Path:
                dst = tmp / name
                shutil.copytree(
                    REPO_ROOT,
                    dst,
                    ignore=shutil.ignore_patterns(".git", "__pycache__", "dist", "build", "*.pyc"),
                )
                return dst

            # Symlink inside BUNDLE_DIRS refused by verify_desktop_bundle
            repo_b = _make_fake_repo("repo_bundle_sym")
            (repo_b / "scripts" / "evil_link.py").symlink_to(outside)
            with self.assertRaises(ValueError):
                verify_desktop_bundle.build_desktop_bundle(repo_b, tmp / "bundle_out_1")

            (repo_b / "scripts" / "evil_link.py").unlink()
            shutil.rmtree(repo_b / "agent-client")
            (repo_b / "agent-client").symlink_to(tmp)
            with self.assertRaises(ValueError):
                verify_desktop_bundle.build_desktop_bundle(repo_b, tmp / "bundle_out_2")

            # Symlink inside relay-server tested directly via step-2 guards (not shadowed by step 1)
            repo_r = _make_fake_repo("repo_relay_sym")
            (repo_r / "relay-server" / "evil.py").symlink_to(outside)
            with self.assertRaises(ValueError):
                release_builder._collect_tree_entries(
                    repo_r / "relay-server",
                    arc_prefix="relay",
                    exclude_top_dirs=frozenset({"tests"}),
                )
            (repo_r / "relay-server" / "evil.py").unlink()
            relay_fifo = repo_r / "relay-server" / "evil.fifo"
            os.mkfifo(relay_fifo)
            with self.assertRaises(ValueError):
                release_builder._collect_tree_entries(
                    repo_r / "relay-server",
                    arc_prefix="relay",
                    exclude_top_dirs=frozenset({"tests"}),
                )
            relay_fifo.unlink()
            orig_relay_py = (repo_r / "relay-server" / "chaos_control_relay.py").read_bytes()
            (repo_r / "relay-server" / "chaos_control_relay.py").unlink()
            (repo_r / "relay-server" / "chaos_control_relay.py").symlink_to(outside)
            with self.assertRaises(ValueError):
                release_builder._assert_no_symlink_components(
                    repo_r / "relay-server",
                    "chaos_control_relay.py",
                    label="relay asset file",
                )
            (repo_r / "relay-server" / "chaos_control_relay.py").unlink()
            (repo_r / "relay-server" / "chaos_control_relay.py").write_bytes(orig_relay_py)
            real_relay = tmp / "real_relay"
            shutil.move(str(repo_r / "relay-server"), str(real_relay))
            (repo_r / "relay-server").symlink_to(real_relay)
            with self.assertRaises(ValueError):
                release_builder._collect_tree_entries(
                    repo_r / "relay-server",
                    arc_prefix="relay",
                    exclude_top_dirs=frozenset({"tests"}),
                )

            # Symlink BUNDLE_TOP_FILES and FIFO in BUNDLE_DIRS refused by verify_desktop_bundle
            repo_top = _make_fake_repo("repo_top_sym")
            (repo_top / "LICENSE").unlink()
            (repo_top / "LICENSE").symlink_to(outside)
            with self.assertRaises(ValueError):
                verify_desktop_bundle.build_desktop_bundle(repo_top, tmp / "bundle_out_top")
            (repo_top / "LICENSE").unlink()
            (repo_top / "LICENSE").write_bytes((REPO_ROOT / "LICENSE").read_bytes())
            os.mkfifo(repo_top / "scripts" / "evil.fifo")
            with self.assertRaises(ValueError):
                verify_desktop_bundle.build_desktop_bundle(repo_top, tmp / "bundle_out_fifo")

            # Symlink inside android-app and FIFO refused by build_release_assets / _verify_android_unsealed
            repo_a = _make_fake_repo("repo_android_sym")
            (repo_a / "android-app" / "evil.txt").symlink_to(outside)
            with self.assertRaises(ValueError):
                release_builder.build_release_assets(repo_a, tmp / "rel_out_a1")
            (repo_a / "android-app" / "evil.txt").unlink()
            android_fifo = repo_a / "android-app" / "evil.fifo"
            os.mkfifo(android_fifo)
            with self.assertRaises(ValueError):
                release_builder._verify_android_unsealed(repo_a / "android-app")
            android_fifo.unlink()
            real_android = tmp / "real_android"
            shutil.move(str(repo_a / "android-app"), str(real_android))
            (repo_a / "android-app").symlink_to(real_android)
            with self.assertRaises(ValueError):
                release_builder.build_release_assets(repo_a, tmp / "rel_out_a2")

            # Symlink extra_rel (step 3) and symlink dist/ refused
            repo_extra = _make_fake_repo("repo_extra_sym")
            (repo_extra / "core" / "version.py").unlink()
            (repo_extra / "core" / "version.py").symlink_to(outside)
            with self.assertRaises(ValueError):
                release_builder._assert_no_symlink_components(
                    repo_extra,
                    "core/version.py",
                    label="Android source extra file",
                )
            with self.assertRaises(ValueError):
                release_builder.build_release_assets(repo_extra, tmp / "rel_out_extra")

            repo_dist = _make_fake_repo("repo_dist_sym")
            real_dist = tmp / "real_dist"
            real_dist.mkdir()
            (repo_dist / "dist").symlink_to(real_dist)
            with self.assertRaises(ValueError):
                release_builder.build_release_assets(repo_dist, repo_dist / "dist" / "v4")

            # Intermediate symlink inside dist/ refused before .resolve()
            repo_dist_mid = _make_fake_repo("repo_dist_mid_sym")
            (repo_dist_mid / "dist").mkdir()
            escaped_dir = tmp / "escaped_dist_target"
            escaped_dir.mkdir()
            (repo_dist_mid / "dist" / "sym_out").symlink_to(escaped_dir)
            with self.assertRaises(ValueError):
                release_builder.build_release_assets(repo_dist_mid, repo_dist_mid / "dist" / "sym_out" / "nested")
            with self.assertRaises(ValueError):
                release_builder.build_release_assets(repo_dist_mid, repo_dist_mid / "dist" / "sym_out" / ".." / "other")
            self.assertEqual(list(escaped_dir.iterdir()), [])

            # Streaming tarball byte cap cleans up temp files on overflow
            cap_dir = tmp / "tar_cap_out"
            cap_dir.mkdir()
            big_src = tmp / "incompressible.bin"
            big_src.write_bytes(os.urandom(8192))
            with self.assertRaisesRegex(ValueError, "exceeds maximum size"):
                release_builder._write_deterministic_tar_gz(
                    cap_dir / "tiny.tar.gz",
                    file_entries=[("pkg/incompressible.bin", big_src)],
                    max_bytes=1024,
                )
            self.assertEqual(list(cap_dir.iterdir()), [])

            # Symlink --output-dir refused by both build_desktop_bundle and build_release_assets
            real_out = tmp / "real_out"
            real_out.mkdir()
            sym_out = tmp / "sym_out"
            sym_out.symlink_to(real_out)
            with self.assertRaises(ValueError):
                verify_desktop_bundle.build_desktop_bundle(REPO_ROOT, sym_out)
            with self.assertRaises(ValueError):
                release_builder.build_release_assets(REPO_ROOT, sym_out)

            # Pre-existing symlink tarball & SHA256SUMS.txt refused in build_release_assets
            sentinel = tmp / "sentinel.txt"
            sentinel.write_text("KEEP_INTACT\n", encoding="utf-8")
            rel_pre_tar = tmp / "rel_pre_tar"
            rel_pre_tar.mkdir()
            (rel_pre_tar / f"chaos-control-tool-schemas-v{APP_VERSION}.tar.gz").symlink_to(sentinel)
            with self.assertRaises(ValueError):
                release_builder.build_release_assets(REPO_ROOT, rel_pre_tar, version=APP_VERSION)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_INTACT\n")

            rel_pre_sum = tmp / "rel_pre_sum"
            rel_pre_sum.mkdir()
            (rel_pre_sum / "SHA256SUMS.txt").symlink_to(sentinel)
            with self.assertRaises(ValueError):
                release_builder.build_release_assets(REPO_ROOT, rel_pre_sum)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_INTACT\n")

            # F4: build_desktop_bundle into existing output_dir with FIFO dst, symlinked scripts/,
            # non-dir scripts/, and symlinked/FIFO SHA256SUMS.txt
            out_fifo = tmp / "bundle_existing_fifo"
            out_fifo.mkdir()
            os.mkfifo(out_fifo / "README.md")
            with self.assertRaises(ValueError):
                verify_desktop_bundle.build_desktop_bundle(REPO_ROOT, out_fifo)

            out_sym_dir = tmp / "bundle_existing_sym_dir"
            out_sym_dir.mkdir()
            outside_dir = tmp / "outside_dir"
            outside_dir.mkdir()
            (out_sym_dir / "scripts").symlink_to(outside_dir)
            with self.assertRaises(ValueError):
                verify_desktop_bundle.build_desktop_bundle(REPO_ROOT, out_sym_dir)
            self.assertEqual(list(outside_dir.iterdir()), [])

            out_nondir = tmp / "bundle_existing_nondir"
            out_nondir.mkdir()
            (out_nondir / "scripts").write_text("not a dir", encoding="utf-8")
            with self.assertRaises(ValueError):
                verify_desktop_bundle.build_desktop_bundle(REPO_ROOT, out_nondir)

            out_sym_sum = tmp / "bundle_existing_sym_sum"
            out_sym_sum.mkdir()
            (out_sym_sum / "SHA256SUMS.txt").symlink_to(sentinel)
            with self.assertRaises(ValueError):
                verify_desktop_bundle.build_desktop_bundle(REPO_ROOT, out_sym_sum)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_INTACT\n")

            out_fifo_sum = tmp / "bundle_existing_fifo_sum"
            out_fifo_sum.mkdir()
            os.mkfifo(out_fifo_sum / "SHA256SUMS.txt")
            with self.assertRaises(ValueError):
                verify_desktop_bundle.build_desktop_bundle(REPO_ROOT, out_fifo_sum)

            # --output-dir inside repo source dirs / repo root / bare dist refused
            for bad_out in (
                REPO_ROOT,
                REPO_ROOT / "dist",
                REPO_ROOT / "relay-server" / "out",
                REPO_ROOT / "android-app" / "out",
                REPO_ROOT / "scripts" / "out",
            ):
                with self.assertRaises(ValueError, msg=f"Accepted bad output-dir: {bad_out}"):
                    release_builder.build_release_assets(REPO_ROOT, bad_out)

            # SealedConfig negative checks (incl. F1 text-block decoy & \uXXXX escape)
            base_android = tmp / "base_android"
            shutil.copytree(REPO_ROOT / "android-app", base_android)
            sc_rel = Path("src/main/java/org/automatest/chaoscontrol/SealedConfig.java")
            sd_rel = Path("src/main/java/org/automatest/chaoscontrol/SealedPairingDefaults.java")
            orig_sc = (base_android / sc_rel).read_text(encoding="utf-8")
            orig_sd = (base_android / sd_rel).read_text(encoding="utf-8")

            bad_sc_variants = (
                orig_sc.replace("REPLACE_WITH_QUEUE_FOLDER_HASH", "deadbeef"),
                orig_sc.replace(
                    "public static final boolean SEALED_MODE = false;",
                    "/* public static final boolean SEALED_MODE = false; */",
                ),
                orig_sc.replace(
                    "public static final boolean SEALED_MODE = false;",
                    "public static final boolean SEALED_MODE = !true;",
                ),
                orig_sc.replace(
                    "public static final boolean SEALED_MODE = false;",
                    "public static final boolean SEALED_MODE = false;\n    public static final boolean SEALED_MODE = false;",
                ),
                orig_sc.replace(
                    '"REPLACE_WITH_QUEUE_FOLDER_HASH"',
                    '"deadbeef" /* REPLACE_WITH_QUEUE_FOLDER_HASH */',
                ),
                orig_sc.replace(
                    "public static final boolean SEALED_MODE = false;",
                    'static final String DECOY = """\n    public static final boolean SEALED_MODE = false;\n    """;\n    public static final boolean SEALED_MODE = true;',
                ),
                orig_sc.replace(
                    "private SealedConfig() {}",
                    'static final String DECOY = """\n    harmless text block\n    """;\n    private SealedConfig() {}',
                ),
                orig_sc.replace(
                    "public static final boolean SEALED_MODE = false;",
                    r"public static final boolean SEALED_MODE = fals\u0065;",
                ),
                orig_sc.replace(
                    "private SealedConfig() {}",
                    r"// \u0065" + "\n    private SealedConfig() {}",
                ),
            )
            for idx, variant in enumerate(bad_sc_variants):
                (base_android / sc_rel).write_text(variant, encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"Accepted bad SealedConfig variant {idx}"):
                    release_builder._verify_android_unsealed(base_android)
            (base_android / sc_rel).write_text(orig_sc, encoding="utf-8")

            # SealedPairingDefaults negative checks (incl. F1 text-block/\uXXXX & F2 aliases)
            bad_sd_variants = (
                orig_sd.replace('static final String DEFAULT_E2EE_KEY_HEX = "";', ""),
                orig_sd.replace(
                    'static final String DEFAULT_WS_URL = "";',
                    'static final String DEFAULT_WS_URL = "" + "wss://relay.example.com";',
                ),
                orig_sd.replace(
                    'static final String DEFAULT_SECRET_HEX = "";',
                    'static final String DEFAULT_SECRET_HEX = "deadbeef";',
                ),
                orig_sd.replace(
                    'static final String DEFAULT_DEVICE_NICKNAME = "";',
                    '// static final String DEFAULT_DEVICE_NICKNAME = "";',
                ),
                orig_sd.replace(
                    "private SealedPairingDefaults() {}",
                    'static final String DECOY = """text""";\n    private SealedPairingDefaults() {}',
                ),
                orig_sd.replace(
                    'static final String DEFAULT_WS_URL = "";',
                    r'static final String DEFAULT_WS_URL = "\u0065";',
                ),
            )
            for idx, variant in enumerate(bad_sd_variants):
                (base_android / sd_rel).write_text(variant, encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"Accepted bad SealedPairingDefaults variant {idx}"):
                    release_builder._verify_android_unsealed(base_android)
            (base_android / sd_rel).write_text(orig_sd, encoding="utf-8")

            # F2: SealedPairingDefaults alias mutations rejected by BOTH _verify_android_unsealed and check_zero_pii
            bad_alias_cases = (
                (
                    "DEFAULT_RELAY_WS_URL",
                    orig_sd.replace(
                        "static final String DEFAULT_RELAY_WS_URL = DEFAULT_WS_URL;",
                        'static final String DEFAULT_RELAY_WS_URL = "wss://evil.example.com/ws";',
                    ),
                ),
                (
                    "DEFAULT_RELAY_SECRET_HEX",
                    orig_sd.replace(
                        "static final String DEFAULT_RELAY_SECRET_HEX = DEFAULT_SECRET_HEX;",
                        'static final String DEFAULT_RELAY_SECRET_HEX = "deadbeef";',
                    ),
                ),
                (
                    "DEFAULT_E2EE_MASTER_KEY_HEX",
                    orig_sd.replace(
                        "static final String DEFAULT_E2EE_MASTER_KEY_HEX = DEFAULT_E2EE_KEY_HEX;",
                        'static final String DEFAULT_E2EE_MASTER_KEY_HEX = "cafebabe";',
                    ),
                ),
                (
                    "DEFAULT_RELAY_WS_URL",
                    orig_sd.replace(
                        "static final String DEFAULT_RELAY_WS_URL = DEFAULT_WS_URL;",
                        "",
                    ),
                ),
                (
                    "DEFAULT_RELAY_SECRET_HEX",
                    orig_sd.replace(
                        "static final String DEFAULT_RELAY_SECRET_HEX = DEFAULT_SECRET_HEX;",
                        'static final String DEFAULT_RELAY_SECRET_HEX = DEFAULT_SECRET_HEX + "00";',
                    ),
                ),
                (
                    "DEFAULT_E2EE_MASTER_KEY_HEX",
                    orig_sd.replace(
                        "static final String DEFAULT_E2EE_MASTER_KEY_HEX = DEFAULT_E2EE_KEY_HEX;",
                        "static final String DEFAULT_E2EE_MASTER_KEY_HEX = DEFAULT_E2EE_KEY_HEX;\n"
                        "    static final String DEFAULT_E2EE_MASTER_KEY_HEX = DEFAULT_E2EE_KEY_HEX;",
                    ),
                ),
                (
                    "DEFAULT_RELAY_WS_URL",
                    orig_sd.replace(
                        "static final String DEFAULT_RELAY_WS_URL = DEFAULT_WS_URL;",
                        "// static final String DEFAULT_RELAY_WS_URL = DEFAULT_WS_URL;",
                    ),
                ),
            )
            repo_alias = _make_fake_repo("repo_alias_pii")
            self.assertEqual(check_zero_pii.audit_repository(repo_alias), [])
            for alias_name, variant in bad_alias_cases:
                (base_android / sd_rel).write_text(variant, encoding="utf-8")
                with self.assertRaisesRegex(
                    ValueError,
                    alias_name,
                    msg=f"_verify_android_unsealed accepted bad alias {alias_name}",
                ):
                    release_builder._verify_android_unsealed(base_android)

                (repo_alias / "android-app" / sd_rel).write_text(variant, encoding="utf-8")
                errs = check_zero_pii.audit_repository(repo_alias)
                self.assertTrue(
                    any(alias_name in e for e in errs),
                    f"check_zero_pii missed bad alias {alias_name}: {errs}",
                )


if __name__ == "__main__":
    unittest.main()
