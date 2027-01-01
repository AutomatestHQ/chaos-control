"""PDCA-2 Wave 1 tests: #438 (D5-A Fleet App Updater), D25-A release_contract.py, #437 (D1-A Named Tunnel)."""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core import fleet_app_updater as fau  # noqa: E402
from core import safe_fs, version_resolver  # noqa: E402
from scripts import chaos_control_tunnel as tunnel_mod  # noqa: E402
from scripts import fleet_doctor  # noqa: E402
from scripts.ci import verify_desktop_bundle  # noqa: E402
from scripts.release import release_contract  # noqa: E402

_INSTALL_SVC_SPEC = importlib.util.spec_from_file_location(
    "install_service_pdca2_test",
    REPO_ROOT / "desktop-agent" / "install_service.py",
)
assert _INSTALL_SVC_SPEC and _INSTALL_SVC_SPEC.loader
install_service = importlib.util.module_from_spec(_INSTALL_SVC_SPEC)
_INSTALL_SVC_SPEC.loader.exec_module(install_service)


def _generate_rsa_keypair_and_cert(tmp_dir: Path, name: str, bits: int = 4096) -> tuple[Path, bytes, str]:
    """Generate a real RSA private key PEM + self-signed X.509 DER cert using openssl."""
    openssl = shutil.which("openssl")
    assert openssl, "openssl is required to generate real RSA-4096 test signing keys"
    key_pem = tmp_dir / f"{name}.key"
    cert_der_path = tmp_dir / f"{name}.der"
    subprocess.run(
        [
            openssl,
            "req",
            "-x509",
            "-newkey",
            f"rsa:{bits}",
            "-nodes",
            "-keyout",
            str(key_pem),
            "-outform",
            "DER",
            "-out",
            str(cert_der_path),
            "-days",
            "365",
            "-subj",
            f"/CN={name}/O=Automatest/C=US",
        ],
        check=True,
        capture_output=True,
        timeout=60,
    )
    cert_der = cert_der_path.read_bytes()
    return key_pem, cert_der, hashlib.sha256(cert_der).hexdigest().lower()


def _sign_sha256_rsa(key_pem: Path, data: bytes) -> bytes:
    """Create a real PKCS#1 v1.5 SHA256withRSA signature using openssl."""
    openssl = shutil.which("openssl")
    assert openssl
    proc = subprocess.run(
        [openssl, "dgst", "-sha256", "-sign", str(key_pem)],
        input=data,
        check=True,
        capture_output=True,
        timeout=30,
    )
    return proc.stdout


def _lp(b: bytes) -> bytes:
    return struct.pack("<I", len(b)) + b


def _build_real_v2_signed_apk(
    apk_path: Path,
    signers: list[tuple[Path, bytes]],
    *,
    extra_payload: bytes = b"dex-payload",
    corrupt_signature: bool = False,
    corrupt_content_digest: bool = False,
    include_v3: bool = False,
) -> Path:
    """Construct a real cryptographically signed APK Signature Scheme v2 (and optionally v3) file."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml", b"manifest")
        zf.writestr("classes.dex", extra_payload)
    zip_bytes = buf.getvalue()
    eocd_off = fau._find_eocd_offset_in_tail(zip_bytes)
    assert eocd_off >= 0
    cd_offset = struct.unpack_from("<I", zip_bytes, eocd_off + 16)[0]

    # Compute real 1 MiB chunked Merkle SHA-256 over sections 1, 3, and EOCD (CD offset == block_start == cd_offset)
    sec1 = zip_bytes[:cd_offset]
    sec3 = zip_bytes[cd_offset:eocd_off]
    sec4 = bytearray(zip_bytes[eocd_off:])
    struct.pack_into("<I", sec4, 16, cd_offset)
    chunks = []
    for sec in (sec1, sec3, bytes(sec4)):
        h = hashlib.sha256()
        h.update(b"\xa5" + struct.pack("<I", len(sec)) + sec)
        chunks.append(h.digest())
    top = hashlib.sha256()
    top.update(b"\x5a" + struct.pack("<I", len(chunks)))
    for c in chunks:
        top.update(c)
    content_digest = bytearray(top.digest())
    if corrupt_content_digest:
        content_digest[0] ^= 0xFF

    encoded_v2_signers: list[bytes] = []
    encoded_v3_signers: list[bytes] = []
    for key_pem, cert_der in signers:
        _, _, _, spki_der = fau.inspect_x509_rsa_public_key(cert_der)
        digest_entry = struct.pack("<I", fau.SIG_ALG_RSA_PKCS1_V15_SHA256) + _lp(bytes(content_digest))
        signed_data_v2 = _lp(_lp(digest_entry)) + _lp(_lp(cert_der)) + _lp(b"")
        sig_v2 = bytearray(_sign_sha256_rsa(key_pem, signed_data_v2))
        if corrupt_signature:
            sig_v2[0] ^= 0xFF
        sig_entry_v2 = struct.pack("<I", fau.SIG_ALG_RSA_PKCS1_V15_SHA256) + _lp(bytes(sig_v2))
        signer_v2 = _lp(signed_data_v2) + _lp(_lp(sig_entry_v2)) + _lp(spki_der)
        encoded_v2_signers.append(_lp(signer_v2))

        if include_v3:
            sdk_range = struct.pack("<II", 31, 0x7FFFFFFF)
            signed_data_v3 = _lp(_lp(digest_entry)) + _lp(_lp(cert_der)) + sdk_range + _lp(b"")
            sig_v3 = bytearray(_sign_sha256_rsa(key_pem, signed_data_v3))
            if corrupt_signature:
                sig_v3[0] ^= 0xFF
            sig_entry_v3 = struct.pack("<I", fau.SIG_ALG_RSA_PKCS1_V15_SHA256) + _lp(bytes(sig_v3))
            signer_v3 = _lp(signed_data_v3) + sdk_range + _lp(_lp(sig_entry_v3)) + _lp(spki_der)
            encoded_v3_signers.append(_lp(signer_v3))

    pairs = bytearray()
    v2_body = struct.pack("<I", fau.APK_SIG_SCHEME_V2_ID) + _lp(b"".join(encoded_v2_signers))
    pairs.extend(struct.pack("<Q", len(v2_body)) + v2_body)
    if include_v3:
        v3_body = struct.pack("<I", fau.APK_SIG_SCHEME_V3_ID) + _lp(b"".join(encoded_v3_signers))
        pairs.extend(struct.pack("<Q", len(v3_body)) + v3_body)
    block_size = len(pairs) + 24
    signing_block = (
        struct.pack("<Q", block_size)
        + bytes(pairs)
        + struct.pack("<Q", block_size)
        + fau.APK_SIG_BLOCK_MAGIC
    )
    new_cd_offset = cd_offset + len(signing_block)
    patched_tail = bytearray(zip_bytes[cd_offset:])
    struct.pack_into("<I", patched_tail, eocd_off - cd_offset + 16, new_cd_offset)
    final_bytes = zip_bytes[:cd_offset] + signing_block + bytes(patched_tail)
    safe_fs.atomic_write_regular_file(apk_path, final_bytes, mode=0o600)
    return apk_path


class TestFleetAppUpdater438(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._td_obj = tempfile.TemporaryDirectory(prefix="cc-fau-438-")
        cls.td = Path(cls._td_obj.name)
        cls.owner_key, cls.owner_der, cls.owner_fp = _generate_rsa_keypair_and_cert(cls.td, "owner4096", 4096)
        cls.wrong_key, cls.wrong_der, cls.wrong_fp = _generate_rsa_keypair_and_cert(cls.td, "other4096", 4096)
        cls.weak_key, cls.weak_der, cls.weak_fp = _generate_rsa_keypair_and_cert(cls.td, "weak2048", 2048)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td_obj.cleanup()

    def _make_manifest_and_apk(
        self,
        sub: Path,
        *,
        pkg: str = fau.PKG_CHAOS_TERMINAL,
        version: str = "4.20270101.2",
        signers: list[tuple[Path, bytes]] | None = None,
        pin_fp: str | None = None,
        corrupt_signature: bool = False,
        corrupt_content_digest: bool = False,
        include_v3: bool = False,
    ) -> tuple[Path, fau.FleetAppRelease, dict[str, str]]:
        sub.mkdir(parents=True, exist_ok=True)
        eff_signers = signers if signers is not None else [(self.owner_key, self.owner_der)]
        eff_pin = pin_fp if pin_fp is not None else self.owner_fp
        apk_name = f"{fau.FLEET_APP_BY_PACKAGE[pkg].app_slug}-v{version}.apk"
        apk_path = sub / apk_name
        _build_real_v2_signed_apk(
            apk_path,
            eff_signers,
            corrupt_signature=corrupt_signature,
            corrupt_content_digest=corrupt_content_digest,
            include_v3=include_v3,
        )
        sha = fau.sha256_regular_file(apk_path)
        vc = version_resolver.version_to_android_code(version)
        doc = {
            "schema": "chaos-fleet-updates/v1",
            "apps": [
                {
                    "package_name": pkg,
                    "version_name": version,
                    "version_code": vc,
                    "apk_filename": apk_name,
                    "apk_sha256": sha,
                    "signer_cert_sha256": eff_pin,
                }
            ],
        }
        releases = fau.parse_fleet_manifest(doc)
        sums = fau.parse_sha256sums(f"{sha}  {apk_name}\n")
        return apk_path, releases[0], sums

    def test_positive_real_v2_and_v3_crypto_and_chaos_control_last_ordering(self) -> None:
        apk_path, rel, sums = self._make_manifest_and_apk(self.td / "pos-v3", include_v3=True)
        res = fau.verify_apk_before_install(
            apk_path,
            rel,
            sums,
            installed_version_code=rel.version_code - 1,
            pinned_signer_sha256=self.owner_fp,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["rsa_key_bits"], 4096)
        self.assertTrue(res["requires_user_consent_package_installer"])

        all_releases = []
        for idx, desc in enumerate(
            [
                fau.FLEET_APP_BY_PACKAGE[fau.PKG_CHAOS_CONTROL],
                fau.FLEET_APP_BY_PACKAGE[fau.PKG_CHAOS_VR],
                fau.FLEET_APP_BY_PACKAGE[fau.PKG_CHAOS_HUB],
                fau.FLEET_APP_BY_PACKAGE[fau.PKG_CHAOS_TERMINAL],
            ]
        ):
            _, r_i, _ = self._make_manifest_and_apk(
                self.td / f"ord-{idx}",
                pkg=desc.package_name,
                version=f"{desc.major}.20270101.{idx}",
            )
            all_releases.append(r_i)
        ordered = fau.order_install_queue(all_releases)
        self.assertEqual(
            [r.package_name for r in ordered],
            [fau.PKG_CHAOS_TERMINAL, fau.PKG_CHAOS_HUB, fau.PKG_CHAOS_VR, fau.PKG_CHAOS_CONTROL],
        )
        nudge = fau.build_post_update_reopen_nudge(ordered)
        self.assertTrue(nudge["self_update_queued"])
        self.assertTrue(nudge["chaos_control_last"])

    def test_corrupt_rsa_sig_and_corrupt_merkle_digest_rejected_even_with_valid_sha256(self) -> None:
        apk_bad_sig, rel_bad_sig, sums_bad_sig = self._make_manifest_and_apk(
            self.td / "bad-rsa-sig",
            corrupt_signature=True,
        )
        with self.assertRaises(fau.FleetUpdateVerificationError) as ctx1:
            fau.verify_apk_before_install(
                apk_bad_sig, rel_bad_sig, sums_bad_sig, installed_version_code=1, pinned_signer_sha256=self.owner_fp
            )
        self.assertEqual(ctx1.exception.error_code, "SIGNATURE_INVALID")

        apk_bad_dig, rel_bad_dig, sums_bad_dig = self._make_manifest_and_apk(
            self.td / "bad-merkle",
            corrupt_content_digest=True,
        )
        with self.assertRaises(fau.FleetUpdateVerificationError) as ctx2:
            fau.verify_apk_before_install(
                apk_bad_dig, rel_bad_dig, sums_bad_dig, installed_version_code=1, pinned_signer_sha256=self.owner_fp
            )
        self.assertEqual(ctx2.exception.error_code, "SIGNATURE_INVALID")

    def test_multi_signer_bypass_rejected_fail_closed(self) -> None:
        apk_dual, rel_dual, sums_dual = self._make_manifest_and_apk(
            self.td / "dual-signer",
            signers=[(self.owner_key, self.owner_der), (self.wrong_key, self.wrong_der)],
            pin_fp=self.owner_fp,
        )
        with self.assertRaises(fau.FleetUpdateVerificationError) as ctx:
            fau.verify_apk_before_install(
                apk_dual, rel_dual, sums_dual, installed_version_code=1, pinned_signer_sha256=self.owner_fp
            )
        self.assertIn(ctx.exception.error_code, ("SIGNER_CERT_MISMATCH", "MULTI_SIGNER_FORBIDDEN"))

    def test_tampered_apk_sha256_wrong_signer_weak_rsa_downgrade_and_reinstall_rejected(self) -> None:
        # 1. Tampered APK file bytes -> SHA256_MISMATCH
        apk_path, rel, sums = self._make_manifest_and_apk(self.td / "tamper")
        raw = bytearray(apk_path.read_bytes())
        raw[0] ^= 0xFF
        apk_path.write_bytes(bytes(raw))
        with self.assertRaises(fau.FleetUpdateVerificationError) as ctx_t:
            fau.verify_apk_before_install(apk_path, rel, sums, installed_version_code=1, pinned_signer_sha256=self.owner_fp)
        self.assertEqual(ctx_t.exception.error_code, "SHA256_MISMATCH")

        # 2. Wrong RSA-4096 signer -> SIGNER_CERT_MISMATCH
        apk_w, rel_w, sums_w = self._make_manifest_and_apk(
            self.td / "wrong-signer", signers=[(self.wrong_key, self.wrong_der)], pin_fp=self.owner_fp
        )
        with self.assertRaises(fau.FleetUpdateVerificationError) as ctx_w:
            fau.verify_apk_before_install(apk_w, rel_w, sums_w, installed_version_code=1, pinned_signer_sha256=self.owner_fp)
        self.assertEqual(ctx_w.exception.error_code, "SIGNER_CERT_MISMATCH")

        # 3. Weak RSA-2048 signer -> RSA_4096_REQUIRED
        apk_k, rel_k, sums_k = self._make_manifest_and_apk(
            self.td / "weak-rsa", signers=[(self.weak_key, self.weak_der)], pin_fp=self.weak_fp
        )
        with self.assertRaises(fau.FleetUpdateVerificationError) as ctx_k:
            fau.verify_apk_before_install(apk_k, rel_k, sums_k, installed_version_code=1, pinned_signer_sha256=self.weak_fp)
        self.assertEqual(ctx_k.exception.error_code, "RSA_4096_REQUIRED")

        # 4. Downgrade & same-version reinstall rejected by default
        apk_ok, rel_ok, sums_ok = self._make_manifest_and_apk(self.td / "dg")
        with self.assertRaises(fau.FleetUpdateVerificationError) as ctx_dg:
            fau.verify_apk_before_install(
                apk_ok, rel_ok, sums_ok, installed_version_code=rel_ok.version_code + 1, pinned_signer_sha256=self.owner_fp
            )
        self.assertEqual(ctx_dg.exception.error_code, "DOWNGRADE_REJECTED")
        with self.assertRaises(fau.FleetUpdateVerificationError) as ctx_eq:
            fau.verify_apk_before_install(
                apk_ok, rel_ok, sums_ok, installed_version_code=rel_ok.version_code, pinned_signer_sha256=self.owner_fp
            )
        self.assertEqual(ctx_eq.exception.error_code, "ALREADY_INSTALLED")

    def test_real_jdk17_fleet_app_updater_and_caliber_async_e2e(self) -> None:
        javac = shutil.which("javac")
        java = shutil.which("java")
        if not javac or not java:
            self.skipTest("JDK 17 javac/java required")

        work = self.td / "java-e2e"
        classes = work / "classes"
        classes.mkdir(parents=True, exist_ok=True)

        apk_term, rel_term, _ = self._make_manifest_and_apk(
            work / "apks", pkg=fau.PKG_CHAOS_TERMINAL, version="4.20270101.3", include_v3=True
        )
        apk_ctl, rel_ctl, _ = self._make_manifest_and_apk(
            work / "apks", pkg=fau.PKG_CHAOS_CONTROL, version="4.20270101.3", include_v3=True
        )
        apk_bad_rsa, rel_bad_rsa, _ = self._make_manifest_and_apk(
            work / "bad-rsa", pkg=fau.PKG_CHAOS_VR, version="1.20270101.2", corrupt_signature=True
        )
        apk_dual, rel_dual, _ = self._make_manifest_and_apk(
            work / "dual",
            pkg=fau.PKG_CHAOS_HUB,
            version="1.20270101.2",
            signers=[(self.owner_key, self.owner_der), (self.wrong_key, self.wrong_der)],
        )
        apk_tampered = work / "apks" / "tampered.apk"
        raw_t = bytearray(apk_term.read_bytes())
        raw_t[10] ^= 0x5A
        apk_tampered.write_bytes(bytes(raw_t))

        manifest_json = json.dumps(
            {
                "schema": "chaos-fleet-updates/v1",
                "apps": [
                    {
                        "package_name": rel_ctl.package_name,
                        "version_name": rel_ctl.version_name,
                        "version_code": rel_ctl.version_code,
                        "apk_filename": rel_ctl.apk_filename,
                        "apk_sha256": rel_ctl.apk_sha256,
                        "signer_cert_sha256": self.owner_fp,
                    },
                    {
                        "package_name": rel_term.package_name,
                        "version_name": rel_term.version_name,
                        "version_code": rel_term.version_code,
                        "apk_filename": rel_term.apk_filename,
                        "apk_sha256": rel_term.apk_sha256,
                        "signer_cert_sha256": self.owner_fp,
                    },
                ],
            }
        )
        sums_txt = f"{rel_ctl.apk_sha256}  {rel_ctl.apk_filename}\n{rel_term.apk_sha256}  {rel_term.apk_filename}\n"
        (work / "manifest.json").write_text(manifest_json, encoding="utf-8")
        (work / "SHA256SUMS.txt").write_text(sums_txt, encoding="utf-8")

        driver_java = work / "FleetUpdaterE2eDriver.java"
        driver_java.write_text(
            """
import org.automatest.chaoscontrol.FleetAppUpdater;
import org.automatest.chaoscontrol.ui.caliber.CaliberAsyncAction;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class FleetUpdaterE2eDriver {
    public static void main(String[] args) throws Exception {
        Path work = Paths.get(args[0]);
        String pin = args[1];
        Path apkTerm = Paths.get(args[2]);
        Path apkCtl = Paths.get(args[3]);
        Path apkTampered = Paths.get(args[4]);
        Path apkBadRsa = Paths.get(args[5]);
        Path apkDual = Paths.get(args[6]);

        // 1. CaliberAsyncAction.forFleetUpdate() 4-phase lifecycle
        CaliberAsyncAction act = CaliberAsyncAction.forFleetUpdate();
        CaliberAsyncAction.TransitionResult t1 = act.tryBegin(1000L, false);
        if (!t1.accepted || t1.tapScale != 0.97d || t1.motionDurationMs != 180) {
            throw new AssertionError("Phase 1/2 mismatch");
        }
        if (act.tryBegin(1010L, false).accepted) {
            throw new AssertionError("In-flight dedupe failed");
        }
        CaliberAsyncAction.TransitionResult ok = act.completeSuccess(t1.token, 1200L, false);
        if (!ok.accepted || ok.motionDurationMs != 220) {
            throw new AssertionError("Phase 3 ConfirmPulse mismatch");
        }
        if (!act.onAutoResetTimer(t1.token).accepted) {
            throw new AssertionError("Phase 4 reset mismatch");
        }

        // 2. Positive real RSA-4096 v2-signed APK E2E + chaos-control LAST
        String mJson = new String(Files.readAllBytes(work.resolve("manifest.json")), StandardCharsets.UTF_8);
        String sTxt = new String(Files.readAllBytes(work.resolve("SHA256SUMS.txt")), StandardCharsets.UTF_8);
        List<FleetAppUpdater.AppReleaseSpec> releases = FleetAppUpdater.parseFleetManifestJson(mJson);
        Map<String, String> sums = FleetAppUpdater.parseSha256Sums(sTxt);

        Map<String, Path> apks = new LinkedHashMap<>();
        apks.put(FleetAppUpdater.PKG_CHAOS_TERMINAL, apkTerm);
        apks.put(FleetAppUpdater.PKG_CHAOS_CONTROL, apkCtl);

        Map<String, FleetAppUpdater.InstalledAppInfo> installed = new LinkedHashMap<>();
        installed.put(FleetAppUpdater.PKG_CHAOS_TERMINAL, new FleetAppUpdater.InstalledAppInfo(FleetAppUpdater.PKG_CHAOS_TERMINAL, "4.20270101.0", 400365000L));
        installed.put(FleetAppUpdater.PKG_CHAOS_CONTROL, new FleetAppUpdater.InstalledAppInfo(FleetAppUpdater.PKG_CHAOS_CONTROL, "4.20270101.0", 400365000L));

        Map<String, String> pins = new LinkedHashMap<>();
        pins.put(FleetAppUpdater.PKG_CHAOS_TERMINAL, pin);
        pins.put(FleetAppUpdater.PKG_CHAOS_CONTROL, pin);

        List<String> dispatchedOrder = new ArrayList<>();
        List<FleetAppUpdater.VerifiedApkResult> verified = FleetAppUpdater.runVerifiedFleetUpdate(
                releases, apks, sums, installed, pins,
                (spec, apkPath, isSelf) -> dispatchedOrder.add(spec.packageName + ":" + isSelf));
        if (verified.size() != 2
                || !dispatchedOrder.get(0).equals(FleetAppUpdater.PKG_CHAOS_TERMINAL + ":false")
                || !dispatchedOrder.get(1).equals(FleetAppUpdater.PKG_CHAOS_CONTROL + ":true")) {
            throw new AssertionError("Unexpected dispatch order: " + dispatchedOrder);
        }

        // 3. Tampered APK -> SHA256_MISMATCH before ANY dispatch
        Map<String, Path> tamperedApks = new LinkedHashMap<>(apks);
        tamperedApks.put(FleetAppUpdater.PKG_CHAOS_TERMINAL, apkTampered);
        List<String> mustBeEmpty = new ArrayList<>();
        try {
            FleetAppUpdater.runVerifiedFleetUpdate(
                    releases, tamperedApks, sums, installed, pins,
                    (spec, apkPath, isSelf) -> mustBeEmpty.add(spec.packageName));
            throw new AssertionError("Tampered APK not rejected");
        } catch (FleetAppUpdater.VerificationException ve) {
            if (!"SHA256_MISMATCH".equals(ve.errorCode)) {
                throw new AssertionError("Expected SHA256_MISMATCH, got " + ve.errorCode);
            }
        }
        if (!mustBeEmpty.isEmpty()) {
            throw new AssertionError("Dispatcher called on tampered APK");
        }

        // 4. Bogus RSA signature with REAL pinned cert -> SIGNATURE_INVALID
        String badRsaSha = FleetAppUpdater.sha256RegularFile(apkBadRsa);
        FleetAppUpdater.AppReleaseSpec badRsaSpec = new FleetAppUpdater.AppReleaseSpec(
                FleetAppUpdater.PKG_CHAOS_VR, "Chaos VR", "chaos-vr",
                "1.20270101.2", 100365002L, apkBadRsa.getFileName().toString(), badRsaSha, pin, false);
        Map<String, String> badRsaSums = new LinkedHashMap<>();
        badRsaSums.put(badRsaSpec.apkFilename, badRsaSha);
        try {
            FleetAppUpdater.verifyApkBeforeInstall(apkBadRsa, badRsaSpec, badRsaSums, 100365000L, pin);
            throw new AssertionError("Corrupt RSA signature not rejected");
        } catch (FleetAppUpdater.VerificationException ve) {
            if (!"SIGNATURE_INVALID".equals(ve.errorCode)) {
                throw new AssertionError("Expected SIGNATURE_INVALID, got " + ve.errorCode);
            }
        }

        // 5. Dual-signer bypass attempt -> SIGNER_CERT_MISMATCH / MULTI_SIGNER_FORBIDDEN
        String dualSha = FleetAppUpdater.sha256RegularFile(apkDual);
        FleetAppUpdater.AppReleaseSpec dualSpec = new FleetAppUpdater.AppReleaseSpec(
                FleetAppUpdater.PKG_CHAOS_HUB, "Chaos Hub", "chaos-hub",
                "1.20270101.2", 100365002L, apkDual.getFileName().toString(), dualSha, pin, false);
        Map<String, String> dualSums = new LinkedHashMap<>();
        dualSums.put(dualSpec.apkFilename, dualSha);
        try {
            FleetAppUpdater.verifyApkBeforeInstall(apkDual, dualSpec, dualSums, 100365000L, pin);
            throw new AssertionError("Multi-signer APK not rejected");
        } catch (FleetAppUpdater.VerificationException ve) {
            if (!"SIGNER_CERT_MISMATCH".equals(ve.errorCode) && !"MULTI_SIGNER_FORBIDDEN".equals(ve.errorCode)) {
                throw new AssertionError("Unexpected error for dual-signer: " + ve.errorCode);
            }
        }

        // 6. Downgrade & CalVer mismatch rejected
        try {
            FleetAppUpdater.verifyApkBeforeInstall(apkTerm, releases.get(1), sums, 499999999L, pin);
            throw new AssertionError("Downgrade not rejected");
        } catch (FleetAppUpdater.VerificationException ve) {
            if (!"DOWNGRADE_REJECTED".equals(ve.errorCode)) {
                throw new AssertionError("Expected DOWNGRADE_REJECTED, got " + ve.errorCode);
            }
        }
        // 7. Sequential session guard rejects unknown/overlapping sessions & handles deferred confirm intent
        Path fakeStaged = work.resolve("staged-cleanup.apk");
        Files.write(fakeStaged, new byte[]{1, 2, 3});
        final boolean[] advanced = new boolean[]{false};
        FleetAppUpdater.registerActiveInstallSession(42, fakeStaged, () -> advanced[0] = true, () -> {});
        if (!FleetAppUpdater.hasActiveInstallSession()
                || FleetAppUpdater.isActiveInstallSession(99)
                || !FleetAppUpdater.isActiveInstallSession(42)) {
            throw new AssertionError("Active session tracking mismatch");
        }
        try {
            FleetAppUpdater.registerActiveInstallSession(43, fakeStaged, () -> {}, () -> {});
            throw new AssertionError("Overlapping active session not rejected");
        } catch (IllegalStateException expected) {
            // expected
        }
        if (!FleetAppUpdater.storePendingConfirmIntent(42, "confirm-token")
                || !"confirm-token".equals(FleetAppUpdater.consumePendingConfirmIntent())
                || FleetAppUpdater.consumePendingConfirmIntent() != null) {
            throw new AssertionError("Deferred pending confirm intent mismatch");
        }
        if (FleetAppUpdater.completeActiveInstallSession(99, true)) {
            throw new AssertionError("Unknown session accepted");
        }
        if (!FleetAppUpdater.completeActiveInstallSession(42, true)
                || FleetAppUpdater.hasActiveInstallSession()
                || !advanced[0]
                || Files.exists(fakeStaged)) {
            throw new AssertionError("Tracked session completion/cleanup failed");
        }
        if (!CaliberAsyncAction.guidanceForErrorCode("INSTALL_UNKNOWN_APPS_REQUIRED").contains("Install unknown apps")) {
            throw new AssertionError("Missing fleet guidance for INSTALL_UNKNOWN_APPS_REQUIRED");
        }
        System.out.println("JAVA_FLEET_UPDATER_CRYPTO_E2E_OK");
    }
}
""",
            encoding="utf-8",
        )

        java_src = REPO_ROOT / "android-app" / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
        subprocess.run(
            [
                javac,
                "--release",
                "17",
                "-encoding",
                "UTF-8",
                "-d",
                str(classes),
                str(java_src / "ui" / "caliber" / "CaliberMotionSpec.java"),
                str(java_src / "ui" / "caliber" / "CaliberAsyncAction.java"),
                str(java_src / "FleetAppUpdater.java"),
                str(driver_java),
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        run_proc = subprocess.run(
            [
                java,
                "-cp",
                str(classes),
                "FleetUpdaterE2eDriver",
                str(work),
                self.owner_fp,
                str(apk_term),
                str(apk_ctl),
                str(apk_tampered),
                str(apk_bad_rsa),
                str(apk_dual),
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertIn("JAVA_FLEET_UPDATER_CRYPTO_E2E_OK", run_proc.stdout)


class TestReleaseContractD25A(unittest.TestCase):
    def test_preflight_succeeds_with_explicit_version_and_skip_signing(self) -> None:
        res = release_contract.run_preflight(REPO_ROOT, version="4.20270101.0", skip_signing_check=True)
        self.assertTrue(res["ok"])
        self.assertEqual(res["version"], "4.20270101.0")
        self.assertEqual(res["version_code"], version_resolver.version_to_android_code("4.20270101.0"))

    def test_verify_dist_dir_requires_apk_when_sealed_and_rejects_idsig_and_tamper(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc-rc-verify-") as td:
            dist = Path(td)
            meta = version_resolver.derive_from_git(REPO_ROOT, major=version_resolver.MAJOR)
            ver = str(meta["version"])
            (dist / "RELEASE_META.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
            (dist / "SHA256SUMS.txt").write_text(
                f"{release_contract._sha256_file(dist / 'RELEASE_META.json')}  RELEASE_META.json\n",
                encoding="utf-8",
            )
            # sealed=True with zero APKs MUST fail closed
            with self.assertRaises(FileNotFoundError):
                release_contract.verify_dist_dir(dist, sealed=True, allow_unsigned_apk=True)

            apk = dist / f"chaos-control-v{ver}.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr(
                    "classes.dex",
                    b"dex\n035\x00Lorg/automatest/chaoscontrol/SealedConfig;Lorg/automatest/chaoscontrol/SealedPairingDefaults;",
                )
            sums = "".join(
                f"{release_contract._sha256_file(p)}  {p.name}\n"
                for p in sorted([dist / "RELEASE_META.json", apk], key=lambda x: x.name)
            )
            (dist / "SHA256SUMS.txt").write_text(sums, encoding="utf-8")

            ok = release_contract.verify_dist_dir(dist, sealed=True, allow_unsigned_apk=True)
            self.assertTrue(ok["ok"])
            self.assertEqual(len(ok["apks"]), 1)

            (dist / "chaos-control.apk.idsig").write_bytes(b"idsig")
            with self.assertRaises(RuntimeError):
                release_contract.verify_dist_dir(dist, sealed=True, allow_unsigned_apk=True)
            (dist / "chaos-control.apk.idsig").unlink()

            apk.write_bytes(apk.read_bytes() + b"x")
            with self.assertRaises(RuntimeError):
                release_contract.verify_dist_dir(dist, sealed=True, allow_unsigned_apk=True)

    def test_publish_drive_rejects_unlisted_rogue_file_and_versioned_tail(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc-rc-pub-") as td:
            dist = Path(td)
            meta = version_resolver.derive_from_git(REPO_ROOT, major=version_resolver.MAJOR)
            ver = str(meta["version"])
            (dist / "RELEASE_META.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
            apk = dist / f"chaos-control-v{ver}.apk"
            apk.write_bytes(b"PK\x05\x06" + b"\x00" * 18)
            sums = "".join(
                f"{release_contract._sha256_file(p)}  {p.name}\n"
                for p in sorted([dist / "RELEASE_META.json", apk], key=lambda x: x.name)
            )
            (dist / "SHA256SUMS.txt").write_text(sums, encoding="utf-8")

            with self.assertRaises(ValueError):
                release_contract.publish_flat_drive(dist, remote=f"gdrive:chaos-control/v{ver}", dry_run=True)

            # Rogue file absent from SHA256SUMS.txt MUST fail closed
            rogue = dist / "rogue.bin"
            rogue.write_bytes(b"evil")
            with self.assertRaises(RuntimeError):
                release_contract.publish_flat_drive(dist, remote="gdrive:chaos-control", dry_run=True)
            rogue.unlink()

            with mock.patch.object(
                release_contract,
                "_rclone_lsjson",
                return_value=[{"Name": "chaos-control-v4.20261231.0-deadbeef.apk"}],
            ):
                plan = release_contract.publish_flat_drive(dist, remote="gdrive:chaos-control", dry_run=True)
            self.assertTrue(plan["ok"])
            self.assertIn("archived-superseded/v4.20261231.0/", plan["archive_moves"][0]["dst"])

    def test_build_sealed_requires_owner_email_and_upgrade_local_executes_real_bundle(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc-rc-upg-") as td:
            root = Path(td)
            # build-sealed without --owner-email or with path-traversal --named-device must fail closed
            rc = release_contract.main(["build-sealed", "--dist-dir", str(root / "dist"), "--json"])
            self.assertEqual(rc, 1)
            rc_bad_dev = release_contract.main([
                "build-sealed",
                "--dist-dir",
                str(root / "dist"),
                "--owner-email",
                "owner@example.com",
                "--named-device",
                "../evil",
                "--json",
            ])
            self.assertEqual(rc_bad_dev, 1)

            # Real end-to-end upgrade_local_desktop(dry_run=False) against a real built bundle
            bundle_dir = root / "bundle"
            dest_dir = root / "install"
            bin_dir = root / "bin"
            fake_home = root / "home"
            fake_xdg = fake_home / ".config"
            fake_home.mkdir(parents=True, exist_ok=True)
            fake_xdg.mkdir(parents=True, exist_ok=True)
            verify_desktop_bundle.build_desktop_bundle(REPO_ROOT, bundle_dir)

            # Ephemeral /tmp/* install_dir MUST fail closed unless explicit opt-in flag is supplied (#461)
            with self.assertRaises(ValueError):
                release_contract.upgrade_local_desktop(
                    bundle_dir,
                    install_dir=dest_dir,
                    bin_dir=bin_dir,
                    restart_service=False,
                    dry_run=False,
                )
            rc_ephem = release_contract.main([
                "upgrade-local",
                "--bundle-dir",
                str(bundle_dir),
                "--install-dir",
                str(dest_dir),
                "--bin-dir",
                str(bin_dir),
                "--json",
            ])
            self.assertEqual(rc_ephem, 1)

            iso_env = dict(os.environ)
            iso_env["HOME"] = str(fake_home)
            iso_env["XDG_CONFIG_HOME"] = str(fake_xdg)
            iso_env["CHAOS_SKIP_SYSTEMCTL"] = "1"
            iso_env["CHAOS_TEST_FORBID_LIVE_SYSTEMD"] = "1"
            res = release_contract.upgrade_local_desktop(
                bundle_dir,
                install_dir=dest_dir,
                bin_dir=bin_dir,
                restart_service=False,
                dry_run=False,
                allow_ephemeral_install_dir=True,
                env=iso_env,
            )
            self.assertTrue(res["ok"])
            self.assertFalse(res["dry_run"])
            self.assertTrue((dest_dir / "chaos-control").is_file())
            self.assertTrue((bin_dir / "chaos-control").is_symlink())


class TestNamedTunnelD1A437(unittest.TestCase):
    def test_named_mode_0600_and_fail_closed_on_0644_or_symlink_even_with_fallback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc-tun-437-") as td:
            root = Path(td)
            tok = root / "cf_tunnel.token"
            tok.write_text("eyJhIjoiZHVtbXktdG9rZW4ifQ==\n", encoding="utf-8")
            os.chmod(tok, 0o600)

            res = tunnel_mod.resolve_tunnel_mode_config(
                mode="named", hostname="relay.automatest.org", token_file=tok, allow_quick_fallback=True
            )
            self.assertEqual(res["effective_mode"], "named")
            self.assertFalse(res["fallback_active"])

            os.chmod(tok, 0o644)
            with self.assertRaises(PermissionError):
                tunnel_mod.resolve_tunnel_mode_config(
                    mode="named", hostname="relay.automatest.org", token_file=tok, allow_quick_fallback=True
                )

            os.chmod(tok, 0o600)
            link = root / "cf_link.token"
            os.symlink(tok, link)
            with self.assertRaises(PermissionError):
                tunnel_mod.resolve_tunnel_mode_config(
                    mode="named", hostname="relay.automatest.org", token_file=link, allow_quick_fallback=True
                )

            # Missing hostname MUST NOT mask insecure 0644 token_file even with allow_quick_fallback=True
            os.chmod(tok, 0o644)
            with self.assertRaises(PermissionError):
                tunnel_mod.resolve_tunnel_mode_config(
                    mode="named", hostname="", token_file=tok, allow_quick_fallback=True
                )
            os.chmod(tok, 0o600)

            fb = tunnel_mod.resolve_tunnel_mode_config(
                mode="named",
                hostname="relay.automatest.org",
                token_file=root / "nonexistent.token",
                allow_quick_fallback=True,
            )
            self.assertEqual(fb["effective_mode"], "quick")
            self.assertTrue(fb["fallback_active"])

    def test_install_service_and_fleet_doctor_enforce_0600_named_token(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc-svc-437-") as td:
            root = Path(td)
            sec = root / "secrets"
            sec.mkdir(mode=0o700)
            units = root / "units"
            tok = sec / "tunnel.token"
            tok.write_text("dummy-token-value\n", encoding="utf-8")
            os.chmod(tok, 0o644)

            self.assertEqual(fleet_doctor.inspect_tunnel_token_file(tok)["code"], "TUNNEL_TOKEN_PERMS_INSECURE")
            doc_bad = fleet_doctor.run_fleet_doctor(
                skip_relay=True,
                skip_process_check=True,
                secrets_dir=sec,
                tunnel_token_file=tok,
            )
            self.assertFalse(doc_bad["ok"])
            self.assertIn("TUNNEL_TOKEN_PERMS_INSECURE", doc_bad["finding_codes"])
            with self.assertRaises(PermissionError):
                install_service.write_workstation_relay_services(
                    secrets_dir=sec,
                    relay_secret="a" * 64,
                    mode="named",
                    hostname="relay.automatest.org",
                    token_file=tok,
                    unit_dir=units,
                    run_systemctl=False,
                )

            os.chmod(tok, 0o600)
            self.assertTrue(fleet_doctor.inspect_tunnel_token_file(tok)["ok"])
            doc_ok = fleet_doctor.run_fleet_doctor(
                skip_relay=True,
                skip_process_check=True,
                secrets_dir=sec,
                tunnel_token_file=tok,
            )
            self.assertTrue(doc_ok["ok"])
            res = install_service.write_workstation_relay_services(
                secrets_dir=sec,
                relay_secret="a" * 64,
                mode="named",
                hostname="relay.automatest.org",
                token_file=tok,
                unit_dir=units,
                run_systemctl=False,
            )
            unit_txt = Path(res["tunnel_unit_path"]).read_text(encoding="utf-8")
            self.assertIn("--mode named", unit_txt)
            self.assertNotIn("dummy-token-value", unit_txt)

    def test_orphan_reaping_cleans_stale_quick_but_never_kills_unrelated_named_app(self) -> None:
        with tempfile.TemporaryDirectory(prefix="cc-reap-437-") as td:
            root = Path(td)
            sec = root / "secrets"
            sec.mkdir(mode=0o700)
            tok = sec / "tunnel.token"
            tok.write_text("named-token-value\n", encoding="utf-8")
            os.chmod(tok, 0o600)

            tunnel_mod._save_tunnel_state(
                sec,
                pid=42424,
                url="https://old-quick-test.trycloudflare" + ".com",
                port=10000,
                mode="quick",
            )
            alive = {42424: True, 99999: True}
            killed: list[tuple[int, int]] = []

            def fake_kill(pid: int, sig: int) -> None:
                killed.append((pid, sig))
                alive[pid] = False

            def fake_cmdline(pid: int) -> list[str] | None:
                if pid == 42424:
                    return ["cloudflared", "tunnel", "--no-autoupdate", "--url", "http://127.0.0.1:10000"]
                if pid == 99999:
                    return ["cloudflared", "tunnel", "run", "--token-file", "/other/app/unrelated.token"]
                return None

            class _FakeProc:
                pid = 52525
                returncode = 0
                stderr = []

                def poll(self) -> int | None:
                    return None

                def terminate(self) -> None:
                    self.returncode = 0

                def wait(self, timeout: float | None = None) -> int:
                    return 0

            stop_ev = tunnel_mod.threading.Event()
            stop_ev.set()
            # 1. Switch quick -> named: stale quick PID 42424 reaped, unrelated app PID 99999 untouched
            rc = tunnel_mod.run_tunnel_supervisor(
                secrets_dir=sec,
                local_port=10000,
                mode="named",
                hostname="relay.automatest.org",
                token_file=tok,
                stop_event=stop_ev,
                popen_factory=lambda *a, **k: _FakeProc(),
                proc_cmdline_fn=fake_cmdline,
                pid_alive_fn=lambda p: alive.get(p, False),
                terminate_pid_fn=fake_kill,
                list_orphan_pids_fn=lambda: [99999],
                preserve_healthy_on_stop=False,
            )
            self.assertEqual(rc, 0)
            self.assertTrue(any(pid == 42424 for pid, _ in killed))
            self.assertFalse(any(pid == 99999 for pid, _ in killed))

            # 2. Quick mode (eff_token_file=None) MUST NEVER kill unrelated named PID 99999
            killed.clear()
            rc2 = tunnel_mod.run_tunnel_supervisor(
                secrets_dir=sec,
                local_port=10000,
                mode="quick",
                stop_event=stop_ev,
                popen_factory=lambda *a, **k: _FakeProc(),
                proc_cmdline_fn=fake_cmdline,
                pid_alive_fn=lambda p: alive.get(p, False),
                terminate_pid_fn=fake_kill,
                list_orphan_pids_fn=lambda: [99999],
                preserve_healthy_on_stop=False,
            )
            self.assertEqual(rc2, 0)
            self.assertEqual(killed, [])


class TestRelayFleetManifestAndApkEndpoint(unittest.TestCase):
    def test_authenticated_fleet_manifest_and_apk_download_endpoints(self) -> None:
        relay_path = REPO_ROOT / "relay-server" / "chaos_control_relay.py"
        spec = importlib.util.spec_from_file_location("relay_pdca2_test", relay_path)
        assert spec and spec.loader
        relay_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(relay_mod)

        async def _run() -> None:
            secret = "f" * 64
            state = relay_mod.RelayState(secret)
            server = await asyncio.start_server(
                lambda r, w: relay_mod.handle_client(state, r, w),
                "127.0.0.1",
                0,
            )
            port = server.sockets[0].getsockname()[1]

            async def _get(req_path: str, auth: str | None) -> tuple[int, bytes]:
                r, w = await asyncio.open_connection("127.0.0.1", port)
                hdrs = f"GET {req_path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                if auth:
                    hdrs += f"Authorization: Bearer {auth}\r\n"
                hdrs += "Connection: close\r\n\r\n"
                w.write(hdrs.encode("ascii"))
                await w.drain()
                raw = await r.read()
                w.close()
                await w.wait_closed()
                head, _, body = raw.partition(b"\r\n\r\n")
                status = int(head.splitlines()[0].split()[1])
                return status, body

            try:
                st_unauth, _ = await _get("/fleet/updates/manifest", None)
                self.assertEqual(st_unauth, 401)

                with mock.patch.dict(os.environ, {"CHAOS_FLEET_MANIFEST_PATH": ""}):
                    st_404, body_404 = await _get("/fleet/updates/manifest", secret)
                self.assertEqual(st_404, 404)
                self.assertEqual(json.loads(body_404)["error"], "FLEET_MANIFEST_NOT_CONFIGURED")

                with tempfile.TemporaryDirectory(prefix="cc-rel-mf-") as td:
                    mf = Path(td) / "fleet_manifest.json"
                    apk_file = Path(td) / "chaos-terminal-v4.20270101.1.apk"
                    apk_file.write_bytes(b"FAKE-APK-BYTES-12345")
                    unlisted_apk = Path(td) / "unlisted-v4.20270101.1.apk"
                    unlisted_apk.write_bytes(b"UNLISTED-APK-BYTES")
                    mf.write_text(
                        json.dumps({
                            "schema": "chaos-fleet-updates/v1",
                            "apps": [{"apk_filename": "chaos-terminal-v4.20270101.1.apk"}],
                        }),
                        encoding="utf-8",
                    )
                    with mock.patch.dict(os.environ, {"CHAOS_FLEET_MANIFEST_PATH": str(mf)}):
                        st_200, body_200 = await _get("/fleet/updates/manifest", secret)
                        st_apk, body_apk = await _get("/fleet/updates/apk/chaos-terminal-v4.20270101.1.apk", secret)
                        st_unlisted, _ = await _get("/fleet/updates/apk/unlisted-v4.20270101.1.apk", secret)
                        st_trav, _ = await _get("/fleet/updates/apk/../secret.apk", secret)
                self.assertEqual(st_200, 200)
                self.assertTrue(json.loads(body_200)["ok"])
                self.assertEqual(st_apk, 200)
                self.assertEqual(body_apk, b"FAKE-APK-BYTES-12345")
                self.assertEqual(st_unlisted, 404)
                self.assertEqual(st_trav, 400)
            finally:
                server.close()
                await server.wait_closed()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
