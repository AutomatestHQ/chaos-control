"""Tests for --desktop-only mode in scripts/codegen/sync_protocol_manifest.py (#96)."""

from __future__ import annotations

import importlib.util
import shutil
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location(
    "sync_protocol_manifest",
    REPO_ROOT / "scripts" / "codegen" / "sync_protocol_manifest.py",
)
assert _SPEC and _SPEC.loader
spm = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(spm)


def _copy_desktop_subset(dst: Path) -> None:
    for rel in (
        "core/protocol_manifest.json",
        spm.TOOL_REGISTRY_REL,
        spm.CRYPTO_REL,
        spm.RISK_GATE_REL,
        spm.RELAY_REL,
    ):
        src = REPO_ROOT / rel
        target = dst / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)


def test_desktop_only_passes_when_android_app_is_absent(tmp_path: Path) -> None:
    _copy_desktop_subset(tmp_path)
    assert spm.main(["--repo-root", str(tmp_path), "--check", "--desktop-only"]) == 0
    assert spm.main(["--repo-root", str(tmp_path), "--check"]) == 1


def test_desktop_only_ignores_stale_android_verifier(tmp_path: Path) -> None:
    _copy_desktop_subset(tmp_path)
    java_path = tmp_path / spm.JAVA_VERIFIER_REL
    java_path.parent.mkdir(parents=True, exist_ok=True)
    java_path.write_text("public class ChaosEnvelopeVerifier { /* stale pre-v4 */ }\n", encoding="utf-8")

    assert spm.main(["--repo-root", str(tmp_path), "--check", "--desktop-only"]) == 0
    assert spm.main(["--repo-root", str(tmp_path), "--check"]) == 1
