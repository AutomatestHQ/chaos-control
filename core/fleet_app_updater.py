# SPDX-License-Identifier: Apache-2.0
"""Cryptographically verified 1-tap Fleet App Updater contract & manifest feed (#438 / D5-A).

Tracks all 4 Chaos Android apps across flat-latest private releases:
  - io.shafthq.chaosterm.android (Chaos Terminal)
  - com.automatest.chaoshub (Chaos Hub)
  - org.automatest.chaosvr (Chaos VR)
  - org.automatest.chaoscontrol (Chaos Control, installed LAST with post-update reopen nudge)

Fail-closed invariants:
  - Verifies exact file SHA-256 against BOTH manifest entry AND SHA256SUMS.txt using a
    single O_NOFOLLOW file descriptor (zero symlink traversal, zero TOCTOU, bounded RAM).
  - Performs real cryptographic APK Signature Scheme v2/v3 verification:
      1. Extracts the highest scheme block (v3.1 -> v3 -> v2) via bounded seek reads.
      2. Enforces exact single-signer pin equality: EVERY signer must use RSA >= 4096 bits
         AND match the pinned RSA-4096 X.509 cert SHA-256 fingerprint (no multi-signer bypass).
      3. Verifies signer public_key matches leaf certificate SubjectPublicKeyInfo DER.
      4. Cryptographically verifies the RSA signature over signed_data (PKCS#1 v1.5
         SHA256withRSA 0x0103 / SHA512withRSA 0x0104).
      5. Cryptographically verifies the signed 1 MiB chunked APK Merkle content digest
         across ZIP sections 1, 3, and patched EOCD section 4.
  - Rejects downgrades and same-version overwrites by default (allow_reinstall=False).
  - Always schedules org.automatest.chaoscontrol LAST so self-replacement never aborts
    sibling app installs mid-batch.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import stat
import struct
from typing import Any, Iterable, Mapping

from core import safe_fs, version_resolver

MAX_APPROVALS = 1
MIN_RSA_KEY_BITS = 4096
MAX_MANIFEST_BYTES = 262_144
MAX_SHA256SUMS_BYTES = 65_536
MAX_APK_VERIFY_BYTES = 512 * 1024 * 1024
MAX_SIGNING_BLOCK_BYTES = 8 * 1024 * 1024
_CHUNK_SIZE_BYTES = 1024 * 1024

PKG_CHAOS_CONTROL = "org.automatest.chaoscontrol"
PKG_CHAOS_TERMINAL = "io.shafthq.chaosterm.android"
PKG_CHAOS_HUB = "com.automatest.chaoshub"
PKG_CHAOS_VR = "org.automatest.chaosvr"

APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
APK_SIG_SCHEME_V2_ID = 0x7109871A
APK_SIG_SCHEME_V3_ID = 0xF05368C0
APK_SIG_SCHEME_V31_ID = 0x1B93AD61

SIG_ALG_RSA_PKCS1_V15_SHA256 = 0x0103
SIG_ALG_RSA_PKCS1_V15_SHA512 = 0x0104

_RSA_OID_VALUE = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01])
_DER_DIGESTINFO_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")
_DER_DIGESTINFO_SHA512_PREFIX = bytes.fromhex("3051300d060960864801650304020305000440")

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,199}$")
_SHA256_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?([^\s/\\]+)$")


@dataclass(frozen=True)
class FleetAppDescriptor:
    package_name: str
    display_name: str
    app_slug: str
    major: int
    install_last: bool = False


FLEET_APPS: tuple[FleetAppDescriptor, ...] = (
    FleetAppDescriptor(PKG_CHAOS_TERMINAL, "Chaos Terminal", "chaos-terminal", 4, False),
    FleetAppDescriptor(PKG_CHAOS_HUB, "Chaos Hub", "chaos-hub", 1, False),
    FleetAppDescriptor(PKG_CHAOS_VR, "Chaos VR", "chaos-vr", 1, False),
    FleetAppDescriptor(PKG_CHAOS_CONTROL, "Chaos Control", "chaos-control", 4, True),
)

FLEET_APP_BY_PACKAGE: dict[str, FleetAppDescriptor] = {app.package_name: app for app in FLEET_APPS}


class FleetUpdateVerificationError(ValueError):
    """Fail-closed verification rejection carrying a canonical error_code."""

    def __init__(self, error_code: str, message: str) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message


@dataclass(frozen=True)
class FleetAppRelease:
    package_name: str
    display_name: str
    app_slug: str
    version_name: str
    version_code: int
    apk_filename: str
    apk_sha256: str
    signer_cert_sha256: str
    apk_size_bytes: int = 0
    install_last: bool = False


@dataclass(frozen=True)
class FleetAppComparison:
    package_name: str
    display_name: str
    app_slug: str
    installed_version_name: str
    installed_version_code: int
    latest_version_name: str
    latest_version_code: int
    status: str
    pill_label: str
    pill_tone: str
    install_last: bool
    eligible_for_install: bool


def _normalize_hex64(raw: Any, *, field_name: str, error_code: str) -> str:
    if not isinstance(raw, str):
        raise FleetUpdateVerificationError(error_code, f"{field_name} must be a 64-char hex string")
    clean = raw.strip().lower().replace(":", "")
    if not _HEX64_RE.fullmatch(clean):
        raise FleetUpdateVerificationError(error_code, f"{field_name} must be 64 lowercase hex characters")
    return clean


def _validate_apk_filename(raw: Any) -> str:
    if not isinstance(raw, str):
        raise FleetUpdateVerificationError("INVALID_MANIFEST", "apk_filename must be a string")
    name = raw.strip()
    if (
        not name
        or ".." in name
        or "/" in name
        or "\\" in name
        or not name.lower().endswith(".apk")
        or not _SAFE_FILENAME_RE.fullmatch(name)
    ):
        raise FleetUpdateVerificationError("INVALID_MANIFEST", f"Unsafe or invalid apk_filename: {raw!r}")
    return name


def parse_sha256sums(text: str) -> dict[str, str]:
    """Strictly parse SHA256SUMS.txt into {filename: lowercase_sha256}."""
    if not isinstance(text, str):
        raise FleetUpdateVerificationError("INVALID_SHA256SUMS", "SHA256SUMS.txt content must be str")
    if len(text.encode("utf-8")) > MAX_SHA256SUMS_BYTES:
        raise FleetUpdateVerificationError("INVALID_SHA256SUMS", "SHA256SUMS.txt exceeds maximum safe size")
    entries: dict[str, str] = {}
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _SHA256_LINE_RE.fullmatch(line)
        if not match:
            raise FleetUpdateVerificationError("INVALID_SHA256SUMS", f"Malformed SHA256SUMS.txt line {lineno}")
        digest = match.group(1).lower()
        filename = match.group(2).strip()
        if ".." in filename or not _SAFE_FILENAME_RE.fullmatch(filename):
            raise FleetUpdateVerificationError("INVALID_SHA256SUMS", f"Unsafe filename line {lineno}: {filename!r}")
        if filename in entries:
            raise FleetUpdateVerificationError("INVALID_SHA256SUMS", f"Duplicate filename: {filename!r}")
        entries[filename] = digest
    if not entries:
        raise FleetUpdateVerificationError("INVALID_SHA256SUMS", "SHA256SUMS.txt contains zero entries")
    return entries


def parse_fleet_manifest(doc: Mapping[str, Any]) -> list[FleetAppRelease]:
    """Parse and validate a private fleet release manifest JSON object."""
    if not isinstance(doc, Mapping):
        raise FleetUpdateVerificationError("INVALID_MANIFEST", "Fleet manifest must be a JSON object")
    raw_apps = doc.get("apps")
    if not isinstance(raw_apps, list) or not raw_apps:
        raise FleetUpdateVerificationError("INVALID_MANIFEST", "Fleet manifest 'apps' must be a non-empty list")

    releases: list[FleetAppRelease] = []
    seen_pkgs: set[str] = set()
    for item in raw_apps:
        if not isinstance(item, Mapping):
            raise FleetUpdateVerificationError("INVALID_MANIFEST", "Each manifest app entry must be an object")
        pkg = str(item.get("package_name") or "").strip()
        desc = FLEET_APP_BY_PACKAGE.get(pkg)
        if desc is None:
            raise FleetUpdateVerificationError("UNKNOWN_PACKAGE", f"Package {pkg!r} is not in canonical Chaos fleet")
        if pkg in seen_pkgs:
            raise FleetUpdateVerificationError("INVALID_MANIFEST", f"Duplicate manifest entry for {pkg!r}")
        seen_pkgs.add(pkg)

        version_name = str(item.get("version_name") or item.get("version") or "").strip().removeprefix("v")
        if not version_resolver.is_valid_version(version_name):
            raise FleetUpdateVerificationError("INVALID_MANIFEST", f"Invalid version_name {version_name!r} for {pkg}")
        raw_vc = item.get("version_code")
        if raw_vc is None:
            raw_vc = item.get("android_version_code")
        if isinstance(raw_vc, bool) or not isinstance(raw_vc, int) or raw_vc <= 0:
            raise FleetUpdateVerificationError("INVALID_MANIFEST", f"Invalid version_code {raw_vc!r} for {pkg}")
        if version_resolver.COMMIT_VERSION_RE.fullmatch(version_name):
            expected_vc = version_resolver.version_to_android_code(version_name)
            if raw_vc != expected_vc:
                raise FleetUpdateVerificationError(
                    "INVALID_MANIFEST",
                    f"version_code {raw_vc} does not match CalVer {version_name} (expected {expected_vc})",
                )

        apk_filename = _validate_apk_filename(item.get("apk_filename"))
        apk_sha256 = _normalize_hex64(item.get("apk_sha256"), field_name="apk_sha256", error_code="INVALID_MANIFEST")
        signer_sha256 = _normalize_hex64(
            item.get("signer_cert_sha256"), field_name="signer_cert_sha256", error_code="SIGNER_UNPINNED"
        )
        raw_size = item.get("apk_size_bytes", 0)
        if isinstance(raw_size, bool) or not isinstance(raw_size, int) or raw_size < 0 or raw_size > MAX_APK_VERIFY_BYTES:
            raise FleetUpdateVerificationError("INVALID_MANIFEST", f"Invalid apk_size_bytes for {pkg}")

        releases.append(
            FleetAppRelease(
                package_name=pkg,
                display_name=desc.display_name,
                app_slug=desc.app_slug,
                version_name=version_name,
                version_code=raw_vc,
                apk_filename=apk_filename,
                apk_sha256=apk_sha256,
                signer_cert_sha256=signer_sha256,
                apk_size_bytes=raw_size,
                install_last=desc.install_last,
            )
        )
    return releases


def compare_installed_vs_latest(
    releases: Iterable[FleetAppRelease],
    installed: Mapping[str, Mapping[str, Any]],
) -> list[FleetAppComparison]:
    """Compare installed versions vs latest manifest entries across all 4 Chaos apps."""
    rel_map = {r.package_name: r for r in releases}
    out: list[FleetAppComparison] = []
    for desc in FLEET_APPS:
        rel = rel_map.get(desc.package_name)
        inst = installed.get(desc.package_name) if isinstance(installed, Mapping) else None
        inst_vc = 0
        inst_vn = ""
        if isinstance(inst, Mapping):
            raw_ivc = inst.get("version_code", 0)
            if isinstance(raw_ivc, int) and not isinstance(raw_ivc, bool) and raw_ivc > 0:
                inst_vc = raw_ivc
            inst_vn = str(inst.get("version_name") or "").strip()

        if rel is None:
            out.append(
                FleetAppComparison(
                    package_name=desc.package_name,
                    display_name=desc.display_name,
                    app_slug=desc.app_slug,
                    installed_version_name=inst_vn or ("Not installed" if inst_vc == 0 else str(inst_vc)),
                    installed_version_code=inst_vc,
                    latest_version_name="Unavailable",
                    latest_version_code=0,
                    status="MANIFEST_MISSING",
                    pill_label="UNAVAILABLE",
                    pill_tone="neutral",
                    install_last=desc.install_last,
                    eligible_for_install=False,
                )
            )
            continue

        if inst_vc == 0:
            status, pill_label, pill_tone, eligible = "NOT_INSTALLED", "INSTALL AVAILABLE", "accent", True
        elif rel.version_code > inst_vc:
            status, pill_label, pill_tone, eligible = "UPDATE_AVAILABLE", "UPDATE AVAILABLE", "accent", True
        elif rel.version_code == inst_vc:
            status, pill_label, pill_tone, eligible = "UP_TO_DATE", "UP TO DATE", "success", False
        else:
            status, pill_label, pill_tone, eligible = "DOWNGRADE_BLOCKED", "DOWNGRADE BLOCKED", "danger", False

        out.append(
            FleetAppComparison(
                package_name=desc.package_name,
                display_name=desc.display_name,
                app_slug=desc.app_slug,
                installed_version_name=inst_vn or ("Not installed" if inst_vc == 0 else str(inst_vc)),
                installed_version_code=inst_vc,
                latest_version_name=rel.version_name,
                latest_version_code=rel.version_code,
                status=status,
                pill_label=pill_label,
                pill_tone=pill_tone,
                install_last=desc.install_last,
                eligible_for_install=eligible,
            )
        )
    return out


def order_install_queue(releases: Iterable[FleetAppRelease]) -> list[FleetAppRelease]:
    """Deterministically order verified updates so org.automatest.chaoscontrol installs LAST."""
    slug_order = {app.package_name: idx for idx, app in enumerate(FLEET_APPS)}
    return sorted(
        releases,
        key=lambda r: (
            1 if (r.install_last or r.package_name == PKG_CHAOS_CONTROL) else 0,
            slug_order.get(r.package_name, 99),
            r.package_name,
        ),
    )


def build_post_update_reopen_nudge(queue: Iterable[FleetAppRelease]) -> dict[str, Any]:
    """Return structured post-MY_PACKAGE_REPLACED 1-tap reopen nudge metadata (#432 / #438)."""
    ordered = order_install_queue(queue)
    self_last = any(r.package_name == PKG_CHAOS_CONTROL for r in ordered)
    return {
        "self_update_queued": self_last,
        "install_order": [r.package_name for r in ordered],
        "chaos_control_last": (ordered[-1].package_name == PKG_CHAOS_CONTROL) if self_last else True,
        "reopen_nudge_title": "Tap to reopen Chaos Control" if self_last else "",
        "reopen_nudge_body": (
            "Chaos Control installs last. After Android confirms the update, tap the reopen notification "
            "to resume the background relay."
            if self_last
            else ""
        ),
    }


def _read_der_tlv(buf: bytes, pos: int) -> tuple[int, int, int, int]:
    """Parse one ASN.1 DER TLV header returning (tag, value_start, value_end, next_pos)."""
    if pos >= len(buf):
        raise FleetUpdateVerificationError("INVALID_CERT_DER", "Unexpected EOF parsing ASN.1 DER")
    tag = buf[pos]
    pos += 1
    if pos >= len(buf):
        raise FleetUpdateVerificationError("INVALID_CERT_DER", "Truncated DER length")
    first_len = buf[pos]
    pos += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_bytes = first_len & 0x7F
        if num_bytes == 0 or num_bytes > 4 or pos + num_bytes > len(buf):
            raise FleetUpdateVerificationError("INVALID_CERT_DER", "Unsupported or truncated DER length")
        length = int.from_bytes(buf[pos : pos + num_bytes], "big")
        pos += num_bytes
    end = pos + length
    if end > len(buf):
        raise FleetUpdateVerificationError("INVALID_CERT_DER", "DER value extends past buffer")
    return tag, pos, end, end


def inspect_x509_rsa_public_key(cert_der: bytes) -> tuple[int, int, int, bytes]:
    """Parse X.509 DER certificate and return (key_bits, modulus_n, exponent_e, spki_der)."""
    if not isinstance(cert_der, (bytes, bytearray)) or len(cert_der) < 32:
        raise FleetUpdateVerificationError("INVALID_CERT_DER", "Certificate DER is empty or too short")
    raw = bytes(cert_der)
    tag, v_start, v_end, next_after = _read_der_tlv(raw, 0)
    if tag != 0x30 or next_after != len(raw):
        raise FleetUpdateVerificationError("INVALID_CERT_DER", "Certificate outer tag is not a single DER SEQUENCE")
    tbs_tag, tbs_pos, tbs_end, _ = _read_der_tlv(raw, v_start)
    if tbs_tag != 0x30 or tbs_end > v_end:
        raise FleetUpdateVerificationError("INVALID_CERT_DER", "TBSCertificate is not SEQUENCE")

    cur = tbs_pos
    if cur < tbs_end and raw[cur] == 0xA0:
        _, _, _, cur = _read_der_tlv(raw, cur)
    for _ in range(5):
        _, _, _, cur = _read_der_tlv(raw, cur)
    spki_tlv_start = cur
    spki_tag, spki_start, spki_end, _ = _read_der_tlv(raw, cur)
    if spki_tag != 0x30 or spki_end > tbs_end:
        raise FleetUpdateVerificationError("INVALID_CERT_DER", "SubjectPublicKeyInfo is not SEQUENCE")
    spki_der = raw[spki_tlv_start:spki_end]
    alg_tag, alg_start, alg_end, next_pos = _read_der_tlv(raw, spki_start)
    if alg_tag != 0x30 or alg_end > spki_end:
        raise FleetUpdateVerificationError("INVALID_CERT_DER", "AlgorithmIdentifier is not SEQUENCE")
    oid_tag, oid_start, oid_end, _ = _read_der_tlv(raw, alg_start)
    if oid_tag != 0x06 or raw[oid_start:oid_end] != _RSA_OID_VALUE:
        raise FleetUpdateVerificationError("RSA_4096_REQUIRED", "Signer certificate public key is not RSA")

    bs_tag, bs_start, bs_end, _ = _read_der_tlv(raw, next_pos)
    if bs_tag != 0x03 or bs_end <= bs_start + 1 or raw[bs_start] != 0x00:
        raise FleetUpdateVerificationError("INVALID_CERT_DER", "Invalid SubjectPublicKey BIT STRING")
    rsa_tag, rsa_start, rsa_end, _ = _read_der_tlv(raw, bs_start + 1)
    if rsa_tag != 0x30 or rsa_end > bs_end:
        raise FleetUpdateVerificationError("INVALID_CERT_DER", "Invalid RSAPublicKey SEQUENCE")
    mod_tag, mod_start, mod_end, exp_pos = _read_der_tlv(raw, rsa_start)
    if mod_tag != 0x02 or mod_end <= mod_start or (raw[mod_start] & 0x80):
        raise FleetUpdateVerificationError("INVALID_CERT_DER", "Invalid or negative RSA modulus INTEGER")
    exp_tag, exp_start, exp_end, _ = _read_der_tlv(raw, exp_pos)
    if exp_tag != 0x02 or exp_end <= exp_start or (raw[exp_start] & 0x80):
        raise FleetUpdateVerificationError("INVALID_CERT_DER", "Invalid or negative RSA exponent INTEGER")
    modulus = int.from_bytes(raw[mod_start:mod_end], "big", signed=False)
    exponent = int.from_bytes(raw[exp_start:exp_end], "big", signed=False)
    if exponent < 3 or exponent % 2 == 0:
        raise FleetUpdateVerificationError("INVALID_CERT_DER", "Invalid RSA public exponent")
    return modulus.bit_length(), modulus, exponent, spki_der


def inspect_x509_rsa_key_bits(cert_der: bytes) -> int:
    """Return RSA modulus bit length from an X.509 DER certificate."""
    bits, _, _, _ = inspect_x509_rsa_public_key(cert_der)
    return bits


def _verify_rsa_pkcs1_v15_signature(
    modulus_n: int,
    exponent_e: int,
    message: bytes,
    signature: bytes,
    *,
    hash_alg: str,
) -> bool:
    """Pure-stdlib PKCS#1 v1.5 RSA signature verification (RFC 8017 Section 8.2.2)."""
    k = (modulus_n.bit_length() + 7) // 8
    if len(signature) != k:
        return False
    s_int = int.from_bytes(signature, "big")
    if s_int >= modulus_n:
        return False
    m_int = pow(s_int, exponent_e, modulus_n)
    em = m_int.to_bytes(k, "big")
    if hash_alg == "sha256":
        t = _DER_DIGESTINFO_SHA256_PREFIX + hashlib.sha256(message).digest()
    elif hash_alg == "sha512":
        t = _DER_DIGESTINFO_SHA512_PREFIX + hashlib.sha512(message).digest()
    else:
        return False
    if k < len(t) + 11:
        return False
    expected_em = b"\x00\x01" + (b"\xff" * (k - len(t) - 3)) + b"\x00" + t
    return hmac.compare_digest(em, expected_em)


def _find_eocd_offset_in_tail(tail: bytes) -> int:
    min_eocd = 22
    if len(tail) < min_eocd:
        return -1
    idx = tail.rfind(b"PK\x05\x06")
    while idx >= 0:
        if idx + 22 <= len(tail):
            comment_len = struct.unpack_from("<H", tail, idx + 20)[0]
            if idx + 22 + comment_len == len(tail):
                return idx
        idx = tail.rfind(b"PK\x05\x06", 0, idx)
    return -1


def _read_lp_bytes(buf: bytes, pos: int) -> tuple[bytes, int]:
    if pos + 4 > len(buf):
        raise FleetUpdateVerificationError("INVALID_SIGNING_BLOCK", "Truncated length-prefixed field")
    length = struct.unpack_from("<I", buf, pos)[0]
    pos += 4
    if length > len(buf) - pos:
        raise FleetUpdateVerificationError("INVALID_SIGNING_BLOCK", "Length-prefixed field out of bounds")
    return buf[pos : pos + length], pos + length


def _pread_exact(fd: int, offset: int, size: int) -> bytes:
    os.lseek(fd, offset, os.SEEK_SET)
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = os.read(fd, min(remaining, 65_536))
        if not chunk:
            raise FleetUpdateVerificationError("APK_UNREADABLE", "Unexpected EOF reading APK section")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _compute_apk_chunked_digest_from_fd(
    fd: int,
    file_size: int,
    block_start: int,
    cd_offset: int,
    eocd_offset: int,
    hash_alg: str,
) -> bytes:
    """Compute official Android APK Signature Scheme v2/v3 1 MiB chunked Merkle digest."""
    new_hash = hashlib.sha256 if hash_alg == "sha256" else hashlib.sha512
    chunk_digests: list[bytes] = []

    def _hash_range(start: int, end: int) -> None:
        pos = start
        while pos < end:
            clen = min(_CHUNK_SIZE_BYTES, end - pos)
            data = _pread_exact(fd, pos, clen)
            h = new_hash()
            h.update(b"\xa5")
            h.update(struct.pack("<I", len(data)))
            h.update(data)
            chunk_digests.append(h.digest())
            pos += clen

    _hash_range(0, block_start)
    _hash_range(cd_offset, eocd_offset)
    eocd_bytes = bytearray(_pread_exact(fd, eocd_offset, file_size - eocd_offset))
    struct.pack_into("<I", eocd_bytes, 16, block_start)
    pos = 0
    while pos < len(eocd_bytes):
        slice_bytes = bytes(eocd_bytes[pos : pos + _CHUNK_SIZE_BYTES])
        h = new_hash()
        h.update(b"\xa5")
        h.update(struct.pack("<I", len(slice_bytes)))
        h.update(slice_bytes)
        chunk_digests.append(h.digest())
        pos += len(slice_bytes)

    top = new_hash()
    top.update(b"\x5a")
    top.update(struct.pack("<I", len(chunk_digests)))
    for d in chunk_digests:
        top.update(d)
    return top.digest()


def _parse_and_verify_scheme_block_from_fd(
    fd: int,
    file_size: int,
    block_start: int,
    cd_offset: int,
    eocd_offset: int,
    scheme_id: int,
    scheme_val: bytes,
    expected_pin: str,
) -> tuple[str, int]:
    """Verify EVERY signer in the chosen APK v2/v3/v3.1 block cryptographically against expected_pin."""
    is_v3_scheme = scheme_id in (APK_SIG_SCHEME_V3_ID, APK_SIG_SCHEME_V31_ID)
    signers_buf, tail_pos = _read_lp_bytes(scheme_val, 0)
    if tail_pos != len(scheme_val) or not signers_buf:
        raise FleetUpdateVerificationError("INVALID_SIGNING_BLOCK", "Empty or malformed signers sequence")

    signer_count = 0
    matched_bits = 0
    digest_cache: dict[str, bytes] = {}
    pos = 0
    while pos < len(signers_buf):
        signer_buf, pos = _read_lp_bytes(signers_buf, pos)
        signer_count += 1
        s_pos = 0
        signed_data_buf, s_pos = _read_lp_bytes(signer_buf, s_pos)
        signer_min_sdk = 0
        signer_max_sdk = 0
        if is_v3_scheme:
            if s_pos + 8 > len(signer_buf):
                raise FleetUpdateVerificationError("INVALID_SIGNING_BLOCK", "Truncated v3 signer minSDK/maxSDK")
            signer_min_sdk, signer_max_sdk = struct.unpack_from("<II", signer_buf, s_pos)
            s_pos += 8
        sigs_buf, s_pos = _read_lp_bytes(signer_buf, s_pos)
        pub_key_der, s_pos = _read_lp_bytes(signer_buf, s_pos)
        if s_pos != len(signer_buf):
            raise FleetUpdateVerificationError("INVALID_SIGNING_BLOCK", "Trailing bytes in APK signer record")

        sd_pos = 0
        digests_seq, sd_pos = _read_lp_bytes(signed_data_buf, sd_pos)
        certs_seq, sd_pos = _read_lp_bytes(signed_data_buf, sd_pos)
        if is_v3_scheme:
            if sd_pos + 8 > len(signed_data_buf):
                raise FleetUpdateVerificationError("INVALID_SIGNING_BLOCK", "Truncated v3 signed_data minSDK/maxSDK")
            sd_min_sdk, sd_max_sdk = struct.unpack_from("<II", signed_data_buf, sd_pos)
            sd_pos += 8
            if signer_min_sdk != sd_min_sdk or signer_max_sdk != sd_max_sdk or signer_min_sdk > signer_max_sdk:
                raise FleetUpdateVerificationError("INVALID_SIGNING_BLOCK", "v3 signer/signed_data SDK range mismatch")
        if sd_pos < len(signed_data_buf):
            _, sd_pos = _read_lp_bytes(signed_data_buf, sd_pos)
        if sd_pos != len(signed_data_buf):
            raise FleetUpdateVerificationError("INVALID_SIGNING_BLOCK", "Trailing bytes in APK signed_data")
        if not certs_seq:
            raise FleetUpdateVerificationError("UNSIGNED_APK", "Signer contains zero certificates")
        leaf_cert_der, _ = _read_lp_bytes(certs_seq, 0)

        bits, mod_n, exp_e, spki_der = inspect_x509_rsa_public_key(leaf_cert_der)
        if bits < MIN_RSA_KEY_BITS:
            raise FleetUpdateVerificationError(
                "RSA_4096_REQUIRED",
                f"Signer RSA key too weak ({bits} bits < {MIN_RSA_KEY_BITS})",
            )
        if not hmac.compare_digest(pub_key_der, spki_der):
            raise FleetUpdateVerificationError(
                "SIGNATURE_INVALID",
                "Signer public_key does not match leaf X.509 certificate SubjectPublicKeyInfo",
            )
        cert_fp = hashlib.sha256(leaf_cert_der).hexdigest().lower()
        if not hmac.compare_digest(cert_fp, expected_pin):
            raise FleetUpdateVerificationError(
                "SIGNER_CERT_MISMATCH",
                "Signer certificate fingerprint does not match pinned RSA-4096 key",
            )

        signed_digests: dict[int, bytes] = {}
        d_pos = 0
        while d_pos < len(digests_seq):
            d_entry, d_pos = _read_lp_bytes(digests_seq, d_pos)
            if len(d_entry) < 8:
                raise FleetUpdateVerificationError("INVALID_SIGNING_BLOCK", "Malformed digest entry")
            sig_alg_id = struct.unpack_from("<I", d_entry, 0)[0]
            dig_bytes, _ = _read_lp_bytes(d_entry, 4)
            signed_digests[sig_alg_id] = dig_bytes

        verified_sig = False
        sig_pos = 0
        while sig_pos < len(sigs_buf):
            sig_entry, sig_pos = _read_lp_bytes(sigs_buf, sig_pos)
            if len(sig_entry) < 8:
                raise FleetUpdateVerificationError("INVALID_SIGNING_BLOCK", "Malformed signature entry")
            sig_alg_id = struct.unpack_from("<I", sig_entry, 0)[0]
            sig_bytes, _ = _read_lp_bytes(sig_entry, 4)
            if sig_alg_id == SIG_ALG_RSA_PKCS1_V15_SHA256:
                hash_alg = "sha256"
            elif sig_alg_id == SIG_ALG_RSA_PKCS1_V15_SHA512:
                hash_alg = "sha512"
            else:
                continue
            if not _verify_rsa_pkcs1_v15_signature(mod_n, exp_e, signed_data_buf, sig_bytes, hash_alg=hash_alg):
                raise FleetUpdateVerificationError("SIGNATURE_INVALID", "APK v2/v3 RSA signature verification failed")
            expected_content_digest = signed_digests.get(sig_alg_id)
            if expected_content_digest is None:
                raise FleetUpdateVerificationError("SIGNATURE_INVALID", "Missing signed content digest for algorithm")
            if hash_alg not in digest_cache:
                digest_cache[hash_alg] = _compute_apk_chunked_digest_from_fd(
                    fd, file_size, block_start, cd_offset, eocd_offset, hash_alg
                )
            if not hmac.compare_digest(digest_cache[hash_alg], expected_content_digest):
                raise FleetUpdateVerificationError("SIGNATURE_INVALID", "APK v2/v3 Merkle content digest mismatch")
            verified_sig = True

        if not verified_sig:
            raise FleetUpdateVerificationError(
                "SIGNATURE_INVALID",
                "No supported verified RSA-4096 PKCS#1 v1.5 signature found in APK Signing Block",
            )
        matched_bits = bits

    if signer_count != 1:
        raise FleetUpdateVerificationError(
            "MULTI_SIGNER_FORBIDDEN",
            f"Expected exactly 1 pinned signer, found {signer_count}",
        )
    return expected_pin, matched_bits


def _verify_apk_v2_v3_from_fd(fd: int, file_size: int, expected_pin: str) -> tuple[str, int]:
    """Verify APK Signing Block v3.1/v3/v2 cryptographically from an open O_NOFOLLOW FD."""
    if file_size < 64 or file_size > MAX_APK_VERIFY_BYTES:
        raise FleetUpdateVerificationError("APK_UNREADABLE", f"APK size out of safe bounds: {file_size}")
    tail_len = min(file_size, 65_535 + 22)
    tail_start = file_size - tail_len
    tail = _pread_exact(fd, tail_start, tail_len)
    eocd_rel = _find_eocd_offset_in_tail(tail)
    if eocd_rel < 0:
        raise FleetUpdateVerificationError("INVALID_APK_ZIP", "APK missing ZIP End of Central Directory")
    eocd_offset = tail_start + eocd_rel
    if eocd_offset >= 20 and _pread_exact(fd, eocd_offset - 20, 4) == b"PK\x06\x07":
        raise FleetUpdateVerificationError("INVALID_APK_ZIP", "ZIP64 APK is not supported")
    cd_size = struct.unpack_from("<I", tail, eocd_rel + 12)[0]
    cd_offset = struct.unpack_from("<I", tail, eocd_rel + 16)[0]
    if cd_offset < 32 or cd_offset > eocd_offset or cd_offset + cd_size != eocd_offset:
        raise FleetUpdateVerificationError("UNSIGNED_APK", "APK has invalid Central Directory bounds")

    footer = _pread_exact(fd, cd_offset - 24, 24)
    if footer[8:24] != APK_SIG_BLOCK_MAGIC:
        raise FleetUpdateVerificationError("UNSIGNED_APK", "APK Signing Block magic missing (v2/v3 required)")
    block_size_footer = struct.unpack_from("<Q", footer, 0)[0]
    if block_size_footer < 24 or block_size_footer > MAX_SIGNING_BLOCK_BYTES or block_size_footer > cd_offset - 8:
        raise FleetUpdateVerificationError("INVALID_SIGNING_BLOCK", "APK Signing Block size out of bounds")
    block_start = cd_offset - (block_size_footer + 8)
    block_bytes = _pread_exact(fd, block_start, block_size_footer + 8)
    block_size_header = struct.unpack_from("<Q", block_bytes, 0)[0]
    if block_size_header != block_size_footer:
        raise FleetUpdateVerificationError("INVALID_SIGNING_BLOCK", "APK Signing Block header/footer size mismatch")

    pairs_end = len(block_bytes) - 24
    pos = 8
    scheme_blocks: dict[int, bytes] = {}
    while pos < pairs_end:
        if pos + 12 > pairs_end:
            raise FleetUpdateVerificationError("INVALID_SIGNING_BLOCK", "Truncated APK Signing Block pair")
        pair_len = struct.unpack_from("<Q", block_bytes, pos)[0]
        pos += 8
        if pair_len < 4 or pair_len > pairs_end - pos:
            raise FleetUpdateVerificationError("INVALID_SIGNING_BLOCK", "APK Signing Block pair length out of bounds")
        pair_id = struct.unpack_from("<I", block_bytes, pos)[0]
        pair_val = block_bytes[pos + 4 : pos + pair_len]
        pos += pair_len
        if pair_id in (APK_SIG_SCHEME_V31_ID, APK_SIG_SCHEME_V3_ID, APK_SIG_SCHEME_V2_ID):
            if pair_id in scheme_blocks:
                raise FleetUpdateVerificationError("INVALID_SIGNING_BLOCK", "Duplicate APK signature scheme block")
            scheme_blocks[pair_id] = pair_val

    for chosen_id in (APK_SIG_SCHEME_V31_ID, APK_SIG_SCHEME_V3_ID, APK_SIG_SCHEME_V2_ID):
        if chosen_id in scheme_blocks:
            return _parse_and_verify_scheme_block_from_fd(
                fd,
                file_size,
                block_start,
                cd_offset,
                eocd_offset,
                chosen_id,
                scheme_blocks[chosen_id],
                expected_pin,
            )
    raise FleetUpdateVerificationError("UNSIGNED_APK", "No v2/v3 APK Signature Scheme block present")


def sha256_regular_file(path: Path) -> str:
    """Compute lowercase SHA-256 of a regular non-symlink file (O_NOFOLLOW)."""
    if safe_fs.is_link_or_junction(path):
        raise FleetUpdateVerificationError("SYMLINK_REFUSED", f"Refusing symlink APK: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise FleetUpdateVerificationError("APK_UNREADABLE", f"Cannot open APK: {exc}") from exc
    h = hashlib.sha256()
    total = 0
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FleetUpdateVerificationError("APK_UNREADABLE", "APK must be a regular file")
        while True:
            chunk = os.read(fd, 65_536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_APK_VERIFY_BYTES:
                raise FleetUpdateVerificationError("APK_TOO_LARGE", "APK exceeds maximum safe verification size")
            h.update(chunk)
    finally:
        os.close(fd)
    return h.hexdigest().lower()


def verify_apk_before_install(
    apk_path: Path,
    release: FleetAppRelease,
    sha256sums_map: Mapping[str, str],
    *,
    installed_version_code: int = 0,
    pinned_signer_sha256: str,
    allow_reinstall: bool = False,
) -> dict[str, Any]:
    """Fail-closed single-FD pre-install verification: allowlist, anti-downgrade, SHA-256 & cryptographic RSA-4096 v2/v3."""
    if release.package_name not in FLEET_APP_BY_PACKAGE:
        raise FleetUpdateVerificationError("UNKNOWN_PACKAGE", f"Package {release.package_name!r} not allowed")
    if isinstance(installed_version_code, bool) or not isinstance(installed_version_code, int) or installed_version_code < 0:
        raise FleetUpdateVerificationError("INVALID_VERSION_CODE", "installed_version_code must be a non-negative int")
    if installed_version_code > 0:
        if release.version_code < installed_version_code:
            raise FleetUpdateVerificationError(
                "DOWNGRADE_REJECTED",
                f"Refusing downgrade for {release.package_name}: {release.version_code} < {installed_version_code}",
            )
        if not allow_reinstall and release.version_code == installed_version_code:
            raise FleetUpdateVerificationError(
                "ALREADY_INSTALLED",
                f"Version {release.version_code} already installed for {release.package_name}",
            )

    expected_pin = _normalize_hex64(
        pinned_signer_sha256,
        field_name="pinned_signer_sha256",
        error_code="SIGNER_UNPINNED",
    )
    if not hmac.compare_digest(release.signer_cert_sha256, expected_pin):
        raise FleetUpdateVerificationError("SIGNER_CERT_MISMATCH", f"Manifest signer pin mismatch for {release.package_name}")

    sums_digest = sha256sums_map.get(release.apk_filename)
    if not sums_digest:
        raise FleetUpdateVerificationError("SHA256SUMS_MISSING_ENTRY", f"APK {release.apk_filename!r} absent from SHA256SUMS.txt")
    norm_sums = _normalize_hex64(sums_digest, field_name="sha256sums_entry", error_code="INVALID_SHA256SUMS")
    if not hmac.compare_digest(norm_sums, release.apk_sha256):
        raise FleetUpdateVerificationError("SHA256_MISMATCH", "Manifest SHA-256 disagrees with SHA256SUMS.txt")

    if safe_fs.is_link_or_junction(apk_path):
        raise FleetUpdateVerificationError("SYMLINK_REFUSED", f"Refusing symlink APK: {apk_path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(apk_path, flags)
    except OSError as exc:
        raise FleetUpdateVerificationError("APK_UNREADABLE", f"Cannot open APK: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FleetUpdateVerificationError("APK_UNREADABLE", "APK must be a regular file")
        file_size = st.st_size
        if file_size <= 0 or file_size > MAX_APK_VERIFY_BYTES:
            raise FleetUpdateVerificationError("APK_UNREADABLE", "APK file size out of safe bounds")

        h = hashlib.sha256()
        os.lseek(fd, 0, os.SEEK_SET)
        remaining = file_size
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 65_536))
            if not chunk:
                raise FleetUpdateVerificationError("APK_UNREADABLE", "Unexpected EOF hashing APK")
            h.update(chunk)
            remaining -= len(chunk)
        actual_sha256 = h.hexdigest().lower()
        if not hmac.compare_digest(actual_sha256, release.apk_sha256):
            raise FleetUpdateVerificationError("SHA256_MISMATCH", f"Tampered APK digest for {release.package_name}")

        matched_fp, matched_bits = _verify_apk_v2_v3_from_fd(fd, file_size, expected_pin)
    finally:
        os.close(fd)

    return {
        "ok": True,
        "package_name": release.package_name,
        "version_name": release.version_name,
        "version_code": release.version_code,
        "apk_sha256": actual_sha256,
        "signer_cert_sha256": matched_fp,
        "rsa_key_bits": matched_bits,
        "install_last": release.install_last,
        "requires_user_consent_package_installer": True,
    }


def build_fleet_manifest_from_staging(
    staging_roots: Mapping[str, Path],
    pinned_signers: Mapping[str, str],
) -> dict[str, Any]:
    """Assemble a private fleet manifest + combined SHA256SUMS from flat-latest per-app dirs."""
    apps_out: list[dict[str, Any]] = []
    combined_sums: dict[str, str] = {}
    for desc in FLEET_APPS:
        root = staging_roots.get(desc.package_name) or staging_roots.get(desc.app_slug)
        if root is None:
            continue
        root_p = Path(root)
        if safe_fs.is_link_or_junction(root_p) or not root_p.is_dir():
            raise FleetUpdateVerificationError("INVALID_STAGING_DIR", f"Invalid staging dir for {desc.app_slug}")
        meta_raw = safe_fs.read_regular_file(root_p / "RELEASE_META.json", limit=MAX_MANIFEST_BYTES)
        sums_raw = safe_fs.read_regular_file(root_p / "SHA256SUMS.txt", limit=MAX_SHA256SUMS_BYTES)
        if meta_raw is None or sums_raw is None:
            raise FleetUpdateVerificationError(
                "INVALID_STAGING_DIR",
                f"Missing RELEASE_META.json or SHA256SUMS.txt for {desc.app_slug}",
            )
        meta = json.loads(meta_raw.decode("utf-8"))
        if not isinstance(meta, dict):
            raise FleetUpdateVerificationError("INVALID_MANIFEST", f"RELEASE_META.json must be object for {desc.app_slug}")
        sums = parse_sha256sums(sums_raw.decode("utf-8"))
        apk_candidates = sorted(name for name in sums if name.lower().endswith(".apk"))
        if len(apk_candidates) != 1:
            raise FleetUpdateVerificationError(
                "INVALID_STAGING_DIR",
                f"Expected exactly 1 APK entry in SHA256SUMS.txt for {desc.app_slug}, found {len(apk_candidates)}",
            )
        apk_name = apk_candidates[0]
        apk_path = root_p / apk_name
        apk_sha = sha256_regular_file(apk_path)
        if not hmac.compare_digest(apk_sha, sums[apk_name]):
            raise FleetUpdateVerificationError("SHA256_MISMATCH", f"Staged APK digest mismatch for {apk_name}")
        pin = _normalize_hex64(
            pinned_signers.get(desc.package_name) or pinned_signers.get(desc.app_slug),
            field_name=f"pinned_signers[{desc.package_name}]",
            error_code="SIGNER_UNPINNED",
        )
        ver = str(meta.get("version") or "").strip().removeprefix("v")
        raw_vc = meta.get("android_version_code")
        if raw_vc is not None:
            if isinstance(raw_vc, bool) or not isinstance(raw_vc, int) or raw_vc <= 0:
                raise FleetUpdateVerificationError("INVALID_MANIFEST", f"Invalid android_version_code for {desc.app_slug}")
            vc = raw_vc
        else:
            vc = version_resolver.version_to_android_code(ver)
        apk_size = apk_path.lstat().st_size
        combined_sums[apk_name] = apk_sha
        apps_out.append(
            {
                "package_name": desc.package_name,
                "display_name": desc.display_name,
                "app_slug": desc.app_slug,
                "version_name": ver,
                "version_code": vc,
                "apk_filename": apk_name,
                "apk_sha256": apk_sha,
                "apk_size_bytes": apk_size,
                "signer_cert_sha256": pin,
                "install_last": desc.install_last,
            }
        )
    sums_text = "".join(f"{combined_sums[k]}  {k}\n" for k in sorted(combined_sums))
    return {
        "schema": "chaos-fleet-updates/v1",
        "max_approvals": MAX_APPROVALS,
        "drive_layout": "flat-latest",
        "apps": apps_out,
        "sha256sums_txt": sums_text,
    }
