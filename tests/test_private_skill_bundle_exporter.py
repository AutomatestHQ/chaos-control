# SPDX-License-Identifier: Apache-2.0
"""Unit tests for desktop-agent/private_skill_bundle_exporter.py."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))


def _load_exporter():
    mod_path = _REPO_ROOT / "desktop-agent" / "private_skill_bundle_exporter.py"
    spec = importlib.util.spec_from_file_location("private_skill_bundle_exporter", mod_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["private_skill_bundle_exporter"] = module
    spec.loader.exec_module(module)
    return module


exporter = _load_exporter()


def _init_git_repo(repo_dir: Path) -> str:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", str(repo_dir)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "test@example.com"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test User"], check=True)
    return _commit_all(repo_dir, "init")


def _commit_all(repo_dir: Path, message: str) -> str:
    subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "--allow-empty", "-m", message], check=True, capture_output=True)
    out = subprocess.check_output(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True)
    return out.strip()


class TestPrivateSkillBundleExporter(unittest.TestCase):
    def test_single_approval_law_constants(self) -> None:
        self.assertEqual(exporter.MAX_APPROVALS, 1)
        self.assertEqual(exporter.MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(exporter.POST_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(exporter.MID_RUN_APPROVAL_POLICY, "FORBIDDEN")
        self.assertEqual(exporter.POST_RUN_APPROVAL_POLICY, "FORBIDDEN")
        self.assertTrue(exporter.PHASE0_READONLY)
        self.assertEqual(exporter.SCHEMA_VERSION, "chaoscontrol-skill-sync-bundle/v1")

    def test_frontmatter_normalization_and_host_key_stripping(self) -> None:
        raw = (
            "\ufeff---  \n"
            'name: "My_Custom Skill"\n'
            "description: |\n"
            "  # Heading line\n"
            "  Does work: safely & fast # v2\n"
            "allowed-tools: bash, read\n"
            "user-invocable: true\n"
            "disable-model-invocation: false\n"
            "argument-hint: [path]\n"
            '"model": local-model\n'
            "agent: coder\n"
            "context: fork\n"
            "hooks:\n"
            "  pre-run: echo ok\n"
            "version: 1.0\n"
            '"foo:bar": baz\n'
            '"my key": plain\n'
            "metadata:\n"
            "  owner: team\n"
            "--- \n"
            "# Body\n"
            "Hello world.\n"
        )
        normalized = exporter.normalize_skill_markdown(raw, "fallback-skill")
        self.assertIn("name: my-custom-skill\n", normalized)
        self.assertIn('description: "# Heading line Does work: safely & fast # v2"\n', normalized)
        self.assertIn("version: 1.0\n", normalized)
        self.assertIn('"foo:bar": baz\n', normalized)
        self.assertIn('"my key": plain\n', normalized)
        self.assertIn('metadata: "owner: team"\n', normalized)
        for key in exporter.HOST_ONLY_FRONTMATTER_KEYS:
            self.assertNotIn(f"{key}:", normalized)
            self.assertNotIn(f'"{key}":', normalized)
        self.assertNotIn("pre-run:", normalized)
        self.assertTrue(normalized.endswith("# Body\nHello world.\n"))

    def test_frontmatter_escaped_quotes_and_duplicate_name_checks(self) -> None:
        raw = (
            "---\n"
            "name: quoted-skill\n"
            'description: "Say \\"hello\\":\\nnow"\n'
            "---\n"
            "Body\n"
        )
        normalized = exporter.normalize_skill_markdown(raw, "fallback")
        self.assertIn('description: "Say \\"hello\\": now"\n', normalized)
        self.assertNotIn('\\\\"', normalized)

        empty_name = '---\nname: ""\ndescription: ok\n---\nBody\n'
        self.assertEqual(exporter._extract_normalized_name(empty_name, "fallback-skill"), "fallback-skill")

        dup_name = "---\nname: one\nname: two\ndescription: ok\n---\nBody\n"
        with self.assertRaises(exporter.SkillBundleError) as ctx:
            exporter.normalize_skill_markdown(dup_name, "fallback")
        self.assertEqual(ctx.exception.code, "SKILL_INVALID_FRONTMATTER")

    def test_extension_remapping_deterministic_and_safe_filenames(self) -> None:
        cases = {
            "scripts/run.mjs": "scripts/run.js",
            "ui/App.tsx": "ui/App.js",
            "lib/helper.ts": "lib/helper.js",
            "config/app.toml": "config/app.txt",
            "src/main.rs": "src/main.txt",
            "Cargo.lock": "Cargo.txt",
            "fix.patch": "fix.txt",
            "daemon.service": "daemon.txt",
            "nginx.conf": "nginx.txt",
            "app.default": "app.txt",
            "policy.sudoers": "policy.txt",
            "events.jsonl": "events.txt",
            "LICENSE": "LICENSE.txt",
            ".gitignore": ".gitignore.txt",
            "scripts/bootstrap": "scripts/bootstrap.txt",
            "SKILL.md": "SKILL.md",
            "notes.txt": "notes.txt",
        }
        for src, expected in cases.items():
            self.assertEqual(exporter.remap_archive_relpath(src), expected)

        unsafe_cases = ["CON.txt", "scripts/NUL", "a:b.txt", "bad\u202ename.txt", "trailing."]
        if os.name != "nt":
            unsafe_cases.append("a\\b.ts")
        for unsafe in unsafe_cases:
            with self.assertRaises(exporter.SkillBundleError) as ctx:
                exporter.remap_archive_relpath(unsafe)
            self.assertEqual(ctx.exception.code, "PATH_INVALID")

    def test_delta_heartbeat_dirty_tree_detection_and_0600_perms(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "repo"
            skill_dir = repo_dir / "skills" / "sample-skill"
            skill_dir.mkdir(parents=True)
            (skill_dir / "SKILL.md").write_text(
                "---\nname: Sample_Skill\ndescription: A: portable skill\nmodel: host\n---\nBody\n",
                encoding="utf-8",
            )
            (skill_dir / "helper.ts").write_text("export const ok = true;\n", encoding="utf-8")
            (skill_dir / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
            head1 = _init_git_repo(repo_dir)

            state_file = root / "state.json"
            out_file = root / "bundle.json"

            # First run: no baseline -> changed=True with full payload.
            rc = exporter.main(
                [
                    "--repo-slug",
                    "AutomatestHQ/example-private-skills",
                    "--repo-dir",
                    str(repo_dir),
                    "--state-file",
                    str(state_file),
                    "--out-file",
                    str(out_file),
                ]
            )
            self.assertEqual(rc, 0)
            raw1 = out_file.read_bytes()
            bundle1 = json.loads(raw1.decode("utf-8"))
            self.assertTrue(bundle1["changed"])
            self.assertEqual(bundle1["head_sha"], head1)
            self.assertEqual(bundle1["skill_count"], 1)
            s_entry = bundle1["changed_skills"]["sample-skill"]
            self.assertIn("helper.js", s_entry["files"])
            self.assertIn("LICENSE.txt", s_entry["files"])
            self.assertNotIn("model:", s_entry["files"]["SKILL.md"])

            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(os.stat(state_file).st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(os.stat(out_file).st_mode), 0o600)

            # Second run: same HEAD and same tree -> compact < 1 KiB heartbeat with changed=False.
            rc2 = exporter.main(
                [
                    "--repo-slug",
                    "AutomatestHQ/example-private-skills",
                    "--repo-dir",
                    str(repo_dir),
                    "--state-file",
                    str(state_file),
                    "--out-file",
                    str(out_file),
                ]
            )
            self.assertEqual(rc2, 0)
            raw2 = out_file.read_bytes()
            self.assertLess(len(raw2), 1024)
            bundle2 = json.loads(raw2.decode("utf-8"))
            self.assertFalse(bundle2["changed"])
            self.assertNotIn("changed_skills", bundle2)
            self.assertEqual(bundle2["tree_sha256"], bundle1["tree_sha256"])

            # Uncommitted edit with same HEAD must trigger changed=True via tree_sha256 drift.
            (skill_dir / "helper.ts").write_text("export const ok = false;\n", encoding="utf-8")
            rc_dirty = exporter.main(
                [
                    "--repo-slug",
                    "AutomatestHQ/example-private-skills",
                    "--repo-dir",
                    str(repo_dir),
                    "--state-file",
                    str(state_file),
                    "--out-file",
                    str(out_file),
                ]
            )
            self.assertEqual(rc_dirty, 0)
            bundle_dirty = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertTrue(bundle_dirty["changed"])
            self.assertNotEqual(bundle_dirty["tree_sha256"], bundle1["tree_sha256"])
            self.assertIn("changed_skills", bundle_dirty)

            # --full forces payload emission even when unchanged and stays deterministic.
            rc3 = exporter.main(
                [
                    "--repo-slug",
                    "AutomatestHQ/example-private-skills",
                    "--repo-dir",
                    str(repo_dir),
                    "--state-file",
                    str(state_file),
                    "--out-file",
                    str(out_file),
                    "--full",
                ]
            )
            self.assertEqual(rc3, 0)
            bundle3 = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertTrue(bundle3["changed"])
            self.assertEqual(bundle3["tree_sha256"], bundle_dirty["tree_sha256"])
            self.assertEqual(bundle3["changed_skills"], bundle_dirty["changed_skills"])

    def test_entry_cap_exceeded_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "repo"
            skill_dir = repo_dir / "skills" / "too-big"
            skill_dir.mkdir(parents=True)
            (skill_dir / "SKILL.md").write_text("---\nname: too-big\ndescription: x\n---\n", encoding="utf-8")
            for idx in range(exporter.MAX_ARCHIVE_ENTRIES):
                (skill_dir / f"f{idx:03d}.txt").write_text("ok\n", encoding="utf-8")
            _init_git_repo(repo_dir)

            with self.assertRaises(exporter.SkillBundleError) as ctx:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir,
                    state_file=root / "state.json",
                    out_file=root / "out.json",
                )
            self.assertEqual(ctx.exception.code, "SKILL_ARCHIVE_ENTRY_CAP_EXCEEDED")

    def test_package_size_cap_and_path_collision_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "repo"
            skill_dir = repo_dir / "skills" / "collide"
            skill_dir.mkdir(parents=True)
            (skill_dir / "SKILL.md").write_text("---\nname: collide\ndescription: x\n---\n", encoding="utf-8")
            (skill_dir / "mod.ts").write_text("export const a = 1;\n", encoding="utf-8")
            (skill_dir / "mod.js").write_text("export const a = 2;\n", encoding="utf-8")
            _init_git_repo(repo_dir)

            with self.assertRaises(exporter.SkillBundleError) as ctx:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir,
                    state_file=root / "state.json",
                    out_file=root / "out.json",
                )
            self.assertEqual(ctx.exception.code, "SKILL_PATH_COLLISION")

            # Remove collision and exceed 2 MiB package byte cap.
            (skill_dir / "mod.ts").unlink()
            (skill_dir / "mod.js").write_bytes(b"a" * (exporter.MAX_PACKAGE_BYTES + 1))
            with self.assertRaises(exporter.SkillBundleError) as ctx2:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir,
                    state_file=root / "state.json",
                    out_file=root / "out.json",
                )
            self.assertEqual(ctx2.exception.code, "SKILL_PACKAGE_SIZE_EXCEEDED")

    def test_duplicate_skill_name_and_nested_skill_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "repo"
            for subdir in ("a/dup-skill", "b/dup-skill"):
                sdir = repo_dir / "skills" / subdir
                sdir.mkdir(parents=True)
                (sdir / "SKILL.md").write_text("---\nname: dup-skill\ndescription: x\n---\n", encoding="utf-8")
            _init_git_repo(repo_dir)

            with self.assertRaises(exporter.SkillBundleError) as ctx:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir,
                    state_file=root / "state.json",
                    out_file=root / "out.json",
                )
            self.assertEqual(ctx.exception.code, "SKILL_NAME_COLLISION")

            # Nested SKILL.md inside another skill directory must fail closed.
            repo2 = root / "repo2"
            outer = repo2 / "skills" / "outer"
            inner = outer / "sub"
            inner.mkdir(parents=True)
            (outer / "SKILL.md").write_text("---\nname: outer\ndescription: x\n---\n", encoding="utf-8")
            (inner / "SKILL.md").write_text("---\nname: inner\ndescription: x\n---\n", encoding="utf-8")
            _init_git_repo(repo2)

            with self.assertRaises(exporter.SkillBundleError) as ctx2:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo2,
                    state_file=root / "state2.json",
                    out_file=root / "out2.json",
                )
            self.assertEqual(ctx2.exception.code, "SKILL_NESTED_UNSUPPORTED")

    def test_symlink_hardlink_traversal_and_io_boundary_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "repo"
            skill_dir = repo_dir / "skills" / "sym-skill"
            skill_dir.mkdir(parents=True)
            (skill_dir / "SKILL.md").write_text("---\nname: sym-skill\ndescription: x\n---\n", encoding="utf-8")
            secret = root / "outside.txt"
            secret.write_text("outside", encoding="utf-8")
            (skill_dir / "link.txt").symlink_to(secret)
            _init_git_repo(repo_dir)

            with self.assertRaises(exporter.SkillBundleError) as ctx:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir,
                    state_file=root / "state.json",
                    out_file=root / "out.json",
                )
            self.assertEqual(ctx.exception.code, "PATH_SYMLINK")

            with self.assertRaises(exporter.SkillBundleError) as ctx2:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir / ".." / "repo",
                    state_file=root / "state.json",
                    out_file=root / "out.json",
                )
            self.assertEqual(ctx2.exception.code, "PATH_TRAVERSAL")

            # Remove file symlink and test hardlink rejection.
            (skill_dir / "link.txt").unlink()
            os.link(secret, skill_dir / "hardlink.txt")
            with self.assertRaises(exporter.SkillBundleError) as ctx_hl:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir,
                    state_file=root / "state.json",
                    out_file=root / "out.json",
                )
            self.assertEqual(ctx_hl.exception.code, "PATH_HARDLINK")
            (skill_dir / "hardlink.txt").unlink()

            # Verify symlink state_file / out_file, lock aliasing, hardlinked lock, and writes inside repo_dir are rejected.
            sym_state = root / "sym_state.json"
            sym_state.symlink_to(secret)
            with self.assertRaises(exporter.SkillBundleError) as ctx3:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir,
                    state_file=sym_state,
                    out_file=root / "out.json",
                )
            self.assertEqual(ctx3.exception.code, "PATH_SYMLINK")

            sym_out = root / "sym_out.json"
            sym_out.symlink_to(secret)
            with self.assertRaises(exporter.SkillBundleError) as ctx4:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir,
                    state_file=root / "state.json",
                    out_file=sym_out,
                )
            self.assertEqual(ctx4.exception.code, "PATH_SYMLINK")

            same_path = root / "same.json"
            with self.assertRaises(exporter.SkillBundleError) as ctx5:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir,
                    state_file=same_path,
                    out_file=same_path,
                )
            self.assertEqual(ctx5.exception.code, "PATH_ALIAS_CONFLICT")

            with self.assertRaises(exporter.SkillBundleError) as ctx5b:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir,
                    state_file=root / "state.json",
                    out_file=root / ".state.json.lock",
                )
            self.assertEqual(ctx5b.exception.code, "PATH_ALIAS_CONFLICT")

            # Hardlinked lock file must fail closed before fchmod.
            hl_dir = root / "hl_lock_dir"
            hl_dir.mkdir()
            os.link(secret, hl_dir / ".state.json.lock")
            with self.assertRaises(exporter.SkillBundleError) as ctx_hl_lock:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir,
                    state_file=hl_dir / "state.json",
                    out_file=root / "out.json",
                )
            self.assertEqual(ctx_hl_lock.exception.code, "PATH_HARDLINK")

            # Symlink parent with missing subdir must not mkdir inside symlink target.
            real_target = root / "real_target"
            real_target.mkdir()
            sym_parent = root / "sym_parent"
            sym_parent.symlink_to(real_target)
            with self.assertRaises(exporter.SkillBundleError) as ctx_sp:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir,
                    state_file=sym_parent / "newsub" / "state.json",
                    out_file=root / "out.json",
                )
            self.assertEqual(ctx_sp.exception.code, "PATH_SYMLINK")
            self.assertFalse((real_target / "newsub").exists())

            with self.assertRaises(exporter.SkillBundleError) as ctx6:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir,
                    state_file=repo_dir / "state.json",
                    out_file=root / "out.json",
                )
            self.assertEqual(ctx6.exception.code, "PHASE0_READONLY_VIOLATION")

            # Subdirectory of a git repo must not adopt parent HEAD.
            with self.assertRaises(exporter.SkillBundleError) as ctx7:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=skill_dir,
                    state_file=root / "state.json",
                    out_file=root / "out.json",
                )
            self.assertEqual(ctx7.exception.code, "REPO_ROOT_MISMATCH")

    def test_corrupt_state_ledger_schema_mismatch_and_non_utf8_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "repo"
            skill_dir = repo_dir / "skills" / "bin-skill"
            skill_dir.mkdir(parents=True)
            (skill_dir / "SKILL.md").write_text("---\nname: bin-skill\ndescription: x\n---\n", encoding="utf-8")
            (skill_dir / "blob.bin").write_bytes(b"\xff\xfe\x00\x01")
            _init_git_repo(repo_dir)

            bad_state = root / "bad_state.json"
            bad_state.write_text("{not-json", encoding="utf-8")
            with self.assertRaises(exporter.SkillBundleError) as ctx:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir,
                    state_file=bad_state,
                    out_file=root / "out.json",
                )
            self.assertEqual(ctx.exception.code, "STATE_LEDGER_CORRUPT")

            wrong_schema = root / "wrong_schema.json"
            wrong_schema.write_text(json.dumps({"schema_version": "secret-schema/v9", "baseline_shas": {}}), encoding="utf-8")
            with self.assertRaises(exporter.SkillBundleError) as ctx_s:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir,
                    state_file=wrong_schema,
                    out_file=root / "out.json",
                )
            self.assertEqual(ctx_s.exception.code, "STATE_LEDGER_CORRUPT")
            self.assertNotIn("secret-schema/v9", str(ctx_s.exception))

            with self.assertRaises(exporter.SkillBundleError) as ctx2:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir,
                    state_file=root / "state.json",
                    out_file=root / "out.json",
                )
            self.assertEqual(ctx2.exception.code, "SKILL_NON_UTF8_FILE")

    def test_secret_leak_blocked_including_bypass_variants_cookie_relpath_and_jwt(self) -> None:
        fake_pem = "-----" + "BEGIN " + "RSA PRIVATE KEY" + "-----\nabc\n"
        fake_pat = "MY_" + "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
        fake_bearer_pad = "Bearer " + "AbCdEfGhIjKlMnO="
        fake_bearer_quoted = "Bearer " + '"' + "tok_" + "1234567890ab" + '"'
        fake_bearer_bypass = "Bearer " + "[REDACTED]" + "val_" + "1234567890"
        fake_header_inline = 'curl -H "X-Api-' + "Key: " + "val_1234567890" + '"'
        fake_header_bypass = "X-Api-" + "Key: " + "[REDACTED]" + "val_123456"
        fake_cookie = "Cookie: a=1; sess" + "ionid=" + "val_0123456789"
        fake_set_cookie = "Set-Cookie: flag=1; au" + "th=" + "deadbeef0123456789; Path=/; HttpOnly"
        fake_aws = "KEY_" + "AK" + "IA" + "0123456789ABCDEF"
        fake_jwt = ".".join(
            (
                "ey" + "JhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0",
                "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
            )
        )

        for payload in (
            fake_pem,
            fake_pat,
            fake_bearer_pad,
            fake_bearer_quoted,
            fake_bearer_bypass,
            fake_header_inline,
            fake_header_bypass,
            fake_cookie,
            fake_set_cookie,
            fake_aws,
            fake_jwt,
        ):
            with self.assertRaises(exporter.SkillBundleError) as ctx:
                exporter.audit_content_for_secrets(payload, "skills/leak/SKILL.md")
            self.assertEqual(ctx.exception.code, "SECRET_LEAK_BLOCKED")

        # Benign redacted doc headers (plain, quoted, JSON) and repeated BEGIN runs must NOT FP or hang.
        for benign in (
            "Authorization: Bearer [REDACTED]\n",
            '{"Authorization": "Bearer [REDACTED]"}\n',
            'Authorization: "[REDACTED]"\n',
            "Authorization: '[REDACTED]'\n",
            'Authorization: "Bearer [REDACTED]"\n',
            'Authorization: Bearer "[REDACTED]"\n',
            'X-Api-Key: "[REDACTED]"\n',
            "BEGIN " * 5000,
        ):
            self.assertEqual(
                exporter.audit_content_for_secrets(benign, "skills/doc/SKILL.md"),
                benign,
            )

        # Secret tokens embedded in rel_path must fail closed without echoing the token.
        for bad_rel in (
            "skills/" + "AK" + "IA" + "0123456789ABCDEF/SKILL.md",
            "skills/" + "sk_" + "live_" + "0123456789abcdef/SKILL.md",
            "skills/" + "gl" + "pat-" + "0123456789abcdef/SKILL.md",
        ):
            with self.assertRaises(exporter.SkillBundleError) as ctx_rp:
                exporter.audit_content_for_secrets("clean body\n", bad_rel)
            self.assertEqual(ctx_rp.exception.code, "SECRET_LEAK_BLOCKED")
            self.assertNotIn(bad_rel, str(ctx_rp.exception))

        # Forbidden .env artifact inside a skill dir must fail closed.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "repo"
            skill_dir = repo_dir / "skills" / "env-skill"
            skill_dir.mkdir(parents=True)
            (skill_dir / "SKILL.md").write_text("---\nname: env-skill\ndescription: ok\n---\n", encoding="utf-8")
            (skill_dir / ".env").write_text("FOO=bar\n", encoding="utf-8")
            _init_git_repo(repo_dir)
            with self.assertRaises(exporter.SkillBundleError) as ctx_env:
                exporter.export_skill_bundle(
                    repo_slug="org/private-skills-pack",
                    repo_dir=repo_dir,
                    state_file=root / "state.json",
                    out_file=root / "out.json",
                )
            self.assertEqual(ctx_env.exception.code, "SECRET_LEAK_BLOCKED")

    def test_unallowlisted_repo_slug_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            repo_dir = root / "repo"
            _init_git_repo(repo_dir)
            rc = exporter.main(
                [
                    "--repo-slug",
                    "untrusted/evil-repo",
                    "--repo-dir",
                    str(repo_dir),
                    "--state-file",
                    str(root / "state.json"),
                    "--out-file",
                    str(root / "out.json"),
                ]
            )
            self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
