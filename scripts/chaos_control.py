#!/usr/bin/env python3
"""
chaos_control.py - ChaosControl v2.0.0 One-Command Sealed Owner-Locked APK Builder & Task Sealer.

Usage:
  ./chaos-control init-and-seal --owner-email <email> \
      [--drive-queue-id <id>] [--drive-results-id <id>] \
      [--relay-spki-pin <sha256>] [--relay-next-spki-pin <sha256>] \
      [--relay-url <https_url>] \
      [--secrets-dir ~/.chaos-control/secrets] \
      [--output dist/chaos-control-sealed.apk] \
      [--bundle-sealed-source] [--verify-only]

  ./chaos-control seal-task --task-json '{"steps":[{"cmd":"start_bg"},{"cmd":"tree"}]}' \
      [--secrets-dir ~/.chaos-control/secrets] [--output /tmp/task-01.json]
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from security import chaos_crypto as cc  # noqa: E402

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
KEYSTORE_ALIAS = "chaoscontrol_owner"


def _write_0600(path: Path, data: bytes | str) -> None:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, raw)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def _ensure_rsa4096_keystore(secrets_dir: Path) -> tuple[Path, str]:
    """
    Create or reuse a persistent 0600 RSA-4096 PKCS#12 Android release signing keystore.
    Passes keystore password strictly via environment variable (`-storepass:env`) so ZERO
    passwords ever appear on process `argv` (CWE-214).
    """
    ks_path = secrets_dir / "android_release_keystore.p12"
    pw_path = secrets_dir / "android_keystore_pass.key"

    if pw_path.is_file():
        os.chmod(pw_path, 0o600)
        ks_pass = pw_path.read_text(encoding="utf-8").strip()
    else:
        ks_pass = secrets.token_hex(32)
        _write_0600(pw_path, ks_pass + "\n")

    if ks_path.is_file():
        os.chmod(ks_path, 0o600)
        return ks_path, ks_pass

    env = dict(os.environ)
    env["CHAOS_KS_PASS"] = ks_pass

    if shutil.which("keytool"):
        cmd = [
            "keytool",
            "-genkeypair",
            "-noprompt",
            "-alias",
            KEYSTORE_ALIAS,
            "-keyalg",
            "RSA",
            "-keysize",
            "4096",
            "-sigalg",
            "SHA256withRSA",
            "-storetype",
            "PKCS12",
            "-validity",
            "10000",
            "-dname",
            "CN=ChaosControl Sealed Owner, OU=Mobile Security, O=Automatest, C=US",
            "-keystore",
            str(ks_path),
            "-storepass:env",
            "CHAOS_KS_PASS",
            "-keypass:env",
            "CHAOS_KS_PASS",
        ]
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"keytool RSA-4096 generation failed: {proc.stderr.strip()}")
        os.chmod(ks_path, 0o600)
        return ks_path, ks_pass

    if shutil.which("openssl"):
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            key_p = td_p / "rsa.key"
            crt_p = td_p / "rsa.crt"
            subprocess.run(
                [
                    "openssl",
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:4096",
                    "-sha256",
                    "-days",
                    "10000",
                    "-nodes",
                    "-keyout",
                    str(key_p),
                    "-out",
                    str(crt_p),
                    "-subj",
                    "/CN=ChaosControl Sealed Owner/O=Automatest",
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    "openssl",
                    "pkcs12",
                    "-export",
                    "-name",
                    KEYSTORE_ALIAS,
                    "-inkey",
                    str(key_p),
                    "-in",
                    str(crt_p),
                    "-out",
                    str(ks_path),
                    "-passout",
                    "env:CHAOS_KS_PASS",
                ],
                env=env,
                check=True,
                capture_output=True,
            )
            os.chmod(ks_path, 0o600)
            return ks_path, ks_pass

    raise RuntimeError("Neither `keytool` nor `openssl` was found to generate RSA-4096 PKCS#12 keystore")


def _resolve_relay_spki_pins(
    secrets_dir: Path,
    primary_pin: str | None,
    next_pin: str | None,
) -> tuple[str, str]:
    """Resolve or persist 64-char SHA-256 leaf SPKI pins for active and standby relay rotation."""
    pins_file = secrets_dir / "relay_spki_pins.json"
    saved: dict[str, str] = {}
    if pins_file.is_file():
        os.chmod(pins_file, 0o600)
        try:
            saved = json.loads(pins_file.read_text(encoding="utf-8"))
        except Exception:
            saved = {}

    def _norm_pin(val: str | None, key_name: str, priv_filename: str) -> str:
        cand = (val or saved.get(key_name) or "").strip().lower()
        if cand:
            if not HEX64_RE.fullmatch(cand):
                raise ValueError(f"Invalid 64-char SHA-256 hex pin for {key_name}: {cand!r}")
            return cand
        priv_pem, spki_der = cc.generate_p256_keypair()
        _write_0600(secrets_dir / priv_filename, priv_pem)
        return hashlib.sha256(spki_der).hexdigest()

    curr_hex = _norm_pin(primary_pin, "relay_spki_pin_sha256", "relay_leaf_primary.pem")
    next_hex = _norm_pin(next_pin, "relay_next_spki_pin_sha256", "relay_leaf_standby_next.pem")
    _write_0600(
        pins_file,
        json.dumps(
            {
                "relay_spki_pin_sha256": curr_hex,
                "relay_next_spki_pin_sha256": next_hex,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
    )
    return curr_hex, next_hex


def run_pre_packaging_security_self_test(vault: dict[str, Any]) -> dict[str, bool]:
    """
    Execute the 6 mandatory fail-closed cryptographic self-tests BEFORE packaging any APK.
    Aborts immediately if any check fails.
    """
    checks: dict[str, bool] = {}
    now_ms = 1_797_548_800_000  # 2026-12-18 deterministic test anchor
    owner_pub = vault["owner_pub_spki_b64"]
    e2ee_key = vault["e2ee_master_key"]
    owner_hash = vault["owner_hash"]

    # 1. Valid ChaosEnvelope v2 round-trip passes
    replay = cc.BoundedReplayCache(max_entries=128)
    valid_task = {
        "task_id": "selftest-valid-01",
        "steps": [
            {"cmd": "start_bg"},
            {"cmd": "tree", "max_nodes": 40},
            {"cmd": "stop_bg"},
        ],
    }
    env_ok = cc.seal_task_envelope(valid_task, vault, seq=1, now_ms=now_ms)
    opened = cc.open_and_verify_envelope(
        env_ok, owner_pub, e2ee_key, owner_hash, replay, now_ms=now_ms + 500
    )
    if opened != valid_task:
        raise RuntimeError("Self-test #1 FAILED: decrypted task did not match original")
    checks["valid_envelope_passes"] = True

    # 2. Rogue ECDSA P-256 key signature rejected BEFORE decryption
    rogue_priv, rogue_spki_der = cc.generate_p256_keypair()
    rogue_vault = {
        **vault,
        "signing_priv_pem": rogue_priv,
        "owner_pub_spki_b64": base64.b64encode(rogue_spki_der).decode("ascii"),
    }
    forged_env = cc.seal_task_envelope(valid_task, rogue_vault, seq=2, now_ms=now_ms)
    try:
        cc.open_and_verify_envelope(
            forged_env, owner_pub, e2ee_key, owner_hash, replay, now_ms=now_ms + 500
        )
        raise RuntimeError("Self-test #2 FAILED: rogue ECDSA key was not rejected!")
    except cc.ChaosSecurityError as exc:
        if exc.code not in ("SIGNATURE_INVALID", "KID_MISMATCH"):
            raise RuntimeError(f"Self-test #2 unexpected rejection code: {exc}") from exc
    checks["rogue_ecdsa_rejected"] = True

    # 3. 1-bit tampered ciphertext rejected
    env_tampered = dict(cc.seal_task_envelope(valid_task, vault, seq=2, now_ms=now_ms))
    ct_raw = bytearray(base64.b64decode(env_tampered["ciphertext_b64"]))
    ct_raw[0] ^= 0x01
    env_tampered["ciphertext_b64"] = base64.b64encode(bytes(ct_raw)).decode("ascii")
    try:
        cc.open_and_verify_envelope(
            env_tampered, owner_pub, e2ee_key, owner_hash, replay, now_ms=now_ms + 500
        )
        raise RuntimeError("Self-test #3 FAILED: 1-bit tampered ciphertext was accepted!")
    except cc.ChaosSecurityError as exc:
        if exc.code not in ("SIGNATURE_INVALID", "GCM_AUTH_FAILED"):
            raise RuntimeError(f"Self-test #3 unexpected rejection code: {exc}") from exc
    checks["tampered_ciphertext_rejected"] = True

    # 4. Replayed nonce rejected
    try:
        cc.open_and_verify_envelope(
            env_ok, owner_pub, e2ee_key, owner_hash, replay, now_ms=now_ms + 600
        )
        raise RuntimeError("Self-test #4 FAILED: replayed envelope nonce was accepted!")
    except cc.ChaosSecurityError as exc:
        if exc.code != "REPLAY_DETECTED":
            raise RuntimeError(f"Self-test #4 unexpected rejection code: {exc}") from exc
    checks["replayed_nonce_rejected"] = True

    # 5. Expired envelope rejected
    env_exp = cc.seal_task_envelope(valid_task, vault, seq=3, ttl_ms=10_000, now_ms=now_ms)
    try:
        cc.open_and_verify_envelope(
            env_exp, owner_pub, e2ee_key, owner_hash, replay, now_ms=now_ms + 15_000
        )
        raise RuntimeError("Self-test #5 FAILED: expired envelope was accepted!")
    except cc.ChaosSecurityError as exc:
        if exc.code != "TTL_EXPIRED":
            raise RuntimeError(f"Self-test #5 unexpected rejection code: {exc}") from exc
    checks["expired_envelope_rejected"] = True

    # 6. Unallowed `shell` command rejected (CWE-78)
    env_shell = cc.seal_task_envelope(
        {"task_id": "bad-shell", "steps": [{"cmd": "shell", "arg": "id"}]},
        vault,
        seq=4,
        now_ms=now_ms,
    )
    try:
        cc.open_and_verify_envelope(
            env_shell, owner_pub, e2ee_key, owner_hash, replay, now_ms=now_ms + 200
        )
        raise RuntimeError("Self-test #6 FAILED: disallowed `shell` command was accepted!")
    except cc.ChaosSecurityError as exc:
        if exc.code != "CWE78_CMD_REJECTED":
            raise RuntimeError(f"Self-test #6 unexpected rejection code: {exc}") from exc
    checks["disallowed_shell_cmd_rejected"] = True

    return checks


def render_sealed_config_java(
    *,
    owner_hash: str,
    owner_spki_b64: str,
    relay_spki_pin: str,
    relay_next_spki_pin: str,
    queue_folder_hash: str,
) -> str:
    """Render SealedConfig.java with SEALED_MODE = true and zero placeholders or private keys."""
    for label, val in [
        ("owner_hash", owner_hash),
        ("relay_spki_pin", relay_spki_pin),
        ("relay_next_spki_pin", relay_next_spki_pin),
        ("queue_folder_hash", queue_folder_hash),
    ]:
        if not HEX64_RE.fullmatch(val):
            raise ValueError(f"{label} must be a 64-char lowercase SHA-256 hex digest")
    base64.b64decode(owner_spki_b64, validate=True)
    if "REPLACE_WITH_" in owner_spki_b64 or "PRIVATE" in owner_spki_b64:
        raise ValueError("Refusing to inject placeholder or private key into SealedConfig.java")

    return f"""package org.automatest.chaoscontrol;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;

/**
 * Generated Owner-Locked SealedConfig for ChaosControl v2.0.0.
 * Contains ONLY stretched digests and public SPKI pins (zero private keys).
 */
public final class SealedConfig {{
    public static final boolean SEALED_MODE = true;

    public static final String OWNER_SUB_PBKDF2_SHA256 = "{owner_hash}";
    public static final String OWNER_ECDSA_SPKI_B64 = "{owner_spki_b64}";
    public static final String RELAY_SPKI_PIN_SHA256 = "{relay_spki_pin}";
    public static final String RELAY_NEXT_SPKI_PIN_SHA256 = "{relay_next_spki_pin}";
    public static final String QUEUE_FOLDER_HASH = "{queue_folder_hash}";

    private SealedConfig() {{}}

    public static void assertSealedOrThrow() {{
        if (!SEALED_MODE
                || isPlaceholder(OWNER_SUB_PBKDF2_SHA256)
                || isPlaceholder(OWNER_ECDSA_SPKI_B64)
                || isPlaceholder(RELAY_SPKI_PIN_SHA256)
                || isPlaceholder(RELAY_NEXT_SPKI_PIN_SHA256)
                || isPlaceholder(QUEUE_FOLDER_HASH)) {{
            throw new SecurityException("EX_CONFIG(78): Unsealed template APK refuses execution");
        }}
    }}

    private static boolean isPlaceholder(String value) {{
        return value == null || value.trim().isEmpty() || value.contains("REPLACE_WITH_");
    }}

    public static boolean isRelaySpkiAllowed(byte[] serverSpkiDer) {{
        assertSealedOrThrow();
        if (serverSpkiDer == null || serverSpkiDer.length == 0) {{
            return false;
        }}
        try {{
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(serverSpkiDer);
            byte[] hexBytes = toLowerHex(digest).getBytes(StandardCharsets.US_ASCII);
            byte[] pinCurrent = RELAY_SPKI_PIN_SHA256.trim().toLowerCase(Locale.ROOT)
                    .getBytes(StandardCharsets.US_ASCII);
            byte[] pinNext = RELAY_NEXT_SPKI_PIN_SHA256.trim().toLowerCase(Locale.ROOT)
                    .getBytes(StandardCharsets.US_ASCII);
            return MessageDigest.isEqual(hexBytes, pinCurrent)
                    || MessageDigest.isEqual(hexBytes, pinNext);
        }} catch (Exception e) {{
            return false;
        }}
    }}

    static String toLowerHex(byte[] bytes) {{
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {{
            sb.append(String.format(Locale.ROOT, "%02x", b & 0xFF));
        }}
        return sb.toString();
    }}
}}
"""


def _verify_javac_sealed_admission(scratch_android_dir: Path) -> bool:
    """
    Compile rendered SealedConfig.java + ChaosEnvelopeVerifier.java with `javac --release 17`
    when JDK 17+ is available (even when Android SDK `aapt2` is absent) to guarantee zero
    compile-time errors in the generated Java admission layer.
    """
    if not shutil.which("javac"):
        return False

    pkg_dir = scratch_android_dir / "src" / "main" / "java" / "org" / "automatest" / "chaoscontrol"
    with tempfile.TemporaryDirectory() as stub_td:
        stub_root = Path(stub_td)
        stubs_src = stub_root / "stubs"
        classes_out = stub_root / "classes"
        classes_out.mkdir(parents=True, exist_ok=True)

        # Minimal compile-time stubs for android.os.Build, android.security.keystore.*, and org.json.*
        (stubs_src / "android" / "os").mkdir(parents=True, exist_ok=True)
        (stubs_src / "android" / "os" / "Build.java").write_text(
            "package android.os;\n"
            "public class Build { public static class VERSION { public static int SDK_INT = 35; } }\n",
            encoding="utf-8",
        )
        (stubs_src / "android" / "security" / "keystore").mkdir(parents=True, exist_ok=True)
        (stubs_src / "android" / "security" / "keystore" / "KeyProperties.java").write_text(
            "package android.security.keystore;\n"
            "public final class KeyProperties {\n"
            "  public static final int PURPOSE_SIGN = 4;\n"
            "  public static final int PURPOSE_VERIFY = 8;\n"
            "  public static final int PURPOSE_AGREE_KEY = 64;\n"
            "  public static final String KEY_ALGORITHM_EC = \"EC\";\n"
            "  public static final String DIGEST_SHA256 = \"SHA-256\";\n"
            "}\n",
            encoding="utf-8",
        )
        (stubs_src / "android" / "security" / "keystore" / "KeyGenParameterSpec.java").write_text(
            "package android.security.keystore;\n"
            "import java.security.spec.AlgorithmParameterSpec;\n"
            "public final class KeyGenParameterSpec implements AlgorithmParameterSpec {\n"
            "  public static final class Builder {\n"
            "    public Builder(String alias, int purposes) {}\n"
            "    public Builder setAlgorithmParameterSpec(AlgorithmParameterSpec spec) { return this; }\n"
            "    public Builder setDigests(String... digests) { return this; }\n"
            "    public Builder setIsStrongBoxBacked(boolean backed) { return this; }\n"
            "    public KeyGenParameterSpec build() { return new KeyGenParameterSpec(); }\n"
            "  }\n"
            "}\n",
            encoding="utf-8",
        )
        (stubs_src / "org" / "json").mkdir(parents=True, exist_ok=True)
        (stubs_src / "org" / "json" / "JSONArray.java").write_text(
            "package org.json;\n"
            "import java.util.*;\n"
            "public class JSONArray {\n"
            "  private final List<Object> list;\n"
            "  public JSONArray() { this.list = new ArrayList<>(); }\n"
            "  public JSONArray(List<?> l) { this.list = new ArrayList<>(l); }\n"
            "  public int length() { return list.size(); }\n"
            "  public JSONArray put(Object v) { list.add(v); return this; }\n"
            "  public JSONObject optJSONObject(int i) {\n"
            "    Object v = (i >= 0 && i < list.size()) ? list.get(i) : null;\n"
            "    return (v instanceof JSONObject) ? (JSONObject) v : null;\n"
            "  }\n"
            "  public JSONObject getJSONObject(int i) {\n"
            "    JSONObject o = optJSONObject(i);\n"
            "    if (o == null) throw new RuntimeException(\"Not JSONObject at \" + i);\n"
            "    return o;\n"
            "  }\n"
            "}\n",
            encoding="utf-8",
        )
        (stubs_src / "org" / "json" / "JSONObject.java").write_text(
            "package org.json;\n"
            "import java.util.*;\n"
            "public class JSONObject {\n"
            "  private final Map<String, Object> map = new LinkedHashMap<>();\n"
            "  public JSONObject() {}\n"
            "  public JSONObject(String s) {\n"
            "    parseInto(s == null ? \"{}\" : s.trim(), this.map);\n"
            "  }\n"
            "  public boolean has(String k) { return map.containsKey(k); }\n"
            "  public Iterator<String> keys() { return map.keySet().iterator(); }\n"
            "  public String getString(String k) {\n"
            "    if (!map.containsKey(k) || map.get(k) == null) throw new RuntimeException(\"Missing \" + k);\n"
            "    return String.valueOf(map.get(k));\n"
            "  }\n"
            "  public String optString(String k, String d) {\n"
            "    Object v = map.get(k);\n"
            "    return v == null ? d : String.valueOf(v);\n"
            "  }\n"
            "  public long getLong(String k) {\n"
            "    Object v = map.get(k);\n"
            "    if (v instanceof Number) return ((Number) v).longValue();\n"
            "    return Long.parseLong(String.valueOf(v));\n"
            "  }\n"
            "  public long optLong(String k, long d) {\n"
            "    Object v = map.get(k);\n"
            "    if (v == null) return d;\n"
            "    if (v instanceof Number) return ((Number) v).longValue();\n"
            "    return Long.parseLong(String.valueOf(v));\n"
            "  }\n"
            "  public int optInt(String k, int d) { return (int) optLong(k, d); }\n"
            "  public boolean optBoolean(String k, boolean d) {\n"
            "    Object v = map.get(k);\n"
            "    if (v == null) return d;\n"
            "    if (v instanceof Boolean) return (Boolean) v;\n"
            "    return Boolean.parseBoolean(String.valueOf(v));\n"
            "  }\n"
            "  public JSONArray optJSONArray(String k) {\n"
            "    Object v = map.get(k);\n"
            "    return (v instanceof JSONArray) ? (JSONArray) v : null;\n"
            "  }\n"
            "  public JSONArray getJSONArray(String k) {\n"
            "    JSONArray a = optJSONArray(k);\n"
            "    if (a == null) throw new RuntimeException(\"Missing array \" + k);\n"
            "    return a;\n"
            "  }\n"
            "  public JSONObject put(String k, Object v) { map.put(k, v); return this; }\n"
            "  private static void parseInto(String src, Map<String, Object> out) {\n"
            "    if (!src.startsWith(\"{\") || !src.endsWith(\"}\")) throw new RuntimeException(\"Bad JSON\");\n"
            "    int[] idx = new int[]{1};\n"
            "    skipWs(src, idx);\n"
            "    while (idx[0] < src.length() && src.charAt(idx[0]) != '}') {\n"
            "      String key = readStr(src, idx);\n"
            "      skipWs(src, idx);\n"
            "      if (src.charAt(idx[0]) != ':') throw new RuntimeException(\"Expected :\");\n"
            "      idx[0]++;\n"
            "      Object val = readVal(src, idx);\n"
            "      out.put(key, val);\n"
            "      skipWs(src, idx);\n"
            "      if (idx[0] < src.length() && src.charAt(idx[0]) == ',') { idx[0]++; skipWs(src, idx); }\n"
            "    }\n"
            "  }\n"
            "  private static Object readVal(String s, int[] idx) {\n"
            "    skipWs(s, idx);\n"
            "    char c = s.charAt(idx[0]);\n"
            "    if (c == '\"') return readStr(s, idx);\n"
            "    if (c == '{') {\n"
            "      int start = idx[0], depth = 0;\n"
            "      boolean inStr = false;\n"
            "      while (idx[0] < s.length()) {\n"
            "        char ch = s.charAt(idx[0]++);\n"
            "        if (ch == '\"') inStr = !inStr;\n"
            "        else if (!inStr && ch == '{') depth++;\n"
            "        else if (!inStr && ch == '}') { depth--; if (depth == 0) break; }\n"
            "        else if (inStr && ch == '\\\\') idx[0]++;\n"
            "      }\n"
            "      return new JSONObject(s.substring(start, idx[0]));\n"
            "    }\n"
            "    if (c == '[') {\n"
            "      idx[0]++;\n"
            "      JSONArray arr = new JSONArray();\n"
            "      skipWs(s, idx);\n"
            "      while (s.charAt(idx[0]) != ']') {\n"
            "        arr.put(readVal(s, idx));\n"
            "        skipWs(s, idx);\n"
            "        if (s.charAt(idx[0]) == ',') { idx[0]++; skipWs(s, idx); }\n"
            "      }\n"
            "      idx[0]++;\n"
            "      return arr;\n"
            "    }\n"
            "    int start = idx[0];\n"
            "    while (idx[0] < s.length() && \",}]\".indexOf(s.charAt(idx[0])) < 0) idx[0]++;\n"
            "    String tok = s.substring(start, idx[0]).trim();\n"
            "    if (\"true\".equals(tok)) return Boolean.TRUE;\n"
            "    if (\"false\".equals(tok)) return Boolean.FALSE;\n"
            "    if (\"null\".equals(tok)) return null;\n"
            "    return Long.parseLong(tok);\n"
            "  }\n"
            "  private static String readStr(String s, int[] idx) {\n"
            "    skipWs(s, idx);\n"
            "    if (s.charAt(idx[0]) != '\"') throw new RuntimeException(\"Expected quote\");\n"
            "    idx[0]++;\n"
            "    StringBuilder sb = new StringBuilder();\n"
            "    while (idx[0] < s.length()) {\n"
            "      char c = s.charAt(idx[0]++);\n"
            "      if (c == '\"') return sb.toString();\n"
            "      if (c == '\\\\') {\n"
            "        char esc = s.charAt(idx[0]++);\n"
            "        if (esc == 'n') sb.append('\\n');\n"
            "        else if (esc == 'r') sb.append('\\r');\n"
            "        else if (esc == 't') sb.append('\\t');\n"
            "        else sb.append(esc);\n"
            "      } else sb.append(c);\n"
            "    }\n"
            "    throw new RuntimeException(\"Unterminated string\");\n"
            "  }\n"
            "  private static void skipWs(String s, int[] idx) {\n"
            "    while (idx[0] < s.length() && Character.isWhitespace(s.charAt(idx[0]))) idx[0]++;\n"
            "  }\n"
            "}\n",
            encoding="utf-8",
        )

        java_files = [
            *(str(p) for p in stubs_src.rglob("*.java")),
            str(pkg_dir / "SealedConfig.java"),
            str(pkg_dir / "ChaosEnvelopeVerifier.java"),
        ]
        proc = subprocess.run(
            ["javac", "--release", "17", "-encoding", "UTF-8", "-d", str(classes_out), *java_files],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"javac verification of SealedConfig/ChaosEnvelopeVerifier failed:\n{proc.stderr}")
    return True


def _has_full_android_sdk() -> bool:
    sdk = os.environ.get("ANDROID_SDK_ROOT") or os.environ.get("ANDROID_HOME") or ""
    if not sdk:
        return False
    sdk_p = Path(sdk)
    if not sdk_p.is_dir():
        return False
    has_bt = any(sdk_p.glob("build-tools/*/aapt2")) and any(sdk_p.glob("build-tools/*/d8"))
    has_plat = any(sdk_p.glob("platforms/android-*/android.jar"))
    shizuku_dir = Path(os.environ.get("SHIZUKU_LIBS_DIR", "/tmp/shizuku-libs"))
    has_shizuku = (shizuku_dir / "shizuku-api.jar").is_file()
    return has_bt and has_plat and has_shizuku


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def cmd_init_and_seal(args: argparse.Namespace) -> int:
    secrets_dir = Path(args.secrets_dir).expanduser().resolve()
    secrets_dir.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    secrets_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(secrets_dir, 0o700)

    # Step 1: Generate or load persistent 0600 secrets + RSA-4096 signing keystore
    vault = cc.generate_owner_vault(secrets_dir, owner_identifier=args.owner_email)
    ks_path, ks_pass = _ensure_rsa4096_keystore(secrets_dir)
    relay_pin, relay_next_pin = _resolve_relay_spki_pins(
        secrets_dir, args.relay_spki_pin, args.relay_next_spki_pin
    )

    relay_sec_file = secrets_dir / "relay_hmac_secret.hex"
    if relay_sec_file.is_file():
        os.chmod(relay_sec_file, 0o600)
        relay_secret_hex = relay_sec_file.read_text(encoding="utf-8").strip()
    else:
        relay_secret_hex = secrets.token_hex(32)
        _write_0600(relay_sec_file, relay_secret_hex + "\n")

    queue_raw = (args.drive_queue_id or "").strip() or "local-direct-queue"
    queue_folder_hash = hashlib.sha256(
        f"ChaosControl-QueueLock-v2|{vault['owner_hash']}|{queue_raw}".encode("utf-8")
    ).hexdigest()

    relay_http_url = (args.relay_url or "https://chaos-control-relay.onrender.com").strip().rstrip("/")
    relay_ws_url = (
        "wss://" + relay_http_url[len("https://") :] + "/ws"
        if relay_http_url.startswith("https://")
        else relay_http_url
    )

    # Partitioned mobile pairing config (NO owner_signing_key.pem & NO keystore password!)
    mobile_pairing_vault = {
        "schema": "chaos-control-pairing-vault/v2",
        "relay_http_url": relay_http_url,
        "relay_ws_url": relay_ws_url,
        "relay_secret_hex": relay_secret_hex,
        "e2ee_master_key_hex": vault["e2ee_master_key_hex"],
        "owner_pub_spki_b64": vault["owner_pub_spki_b64"],
        "owner_spki_sha256": vault["kid"],
        "owner_hash": vault["owner_hash"],
        "allow_main_display_default": False,
    }
    mobile_vault_path = secrets_dir / "mobile_pairing_vault_v2.json"
    _write_0600(mobile_vault_path, json.dumps(mobile_pairing_vault, indent=2, sort_keys=True) + "\n")

    # Step 2: Automated Pre-Packaging Security Self-Test (aborts build if any check fails!)
    self_test_results = run_pre_packaging_security_self_test(vault)

    # Step 3: Materialize isolated scratch copy, inject SealedConfig.java, compile/bundle + SHA256SUMS.txt
    output_apk = Path(args.output).expanduser().resolve()
    out_dir = output_apk.parent
    out_dir.mkdir(parents=True, exist_ok=True)

    emitted_artifacts: list[Path] = []
    javac_verified = False
    built_signed_apk = False

    with tempfile.TemporaryDirectory(prefix="chaos_sealed_build_") as scratch_td:
        scratch_root = Path(scratch_td)
        os.chmod(scratch_root, 0o700)
        scratch_android = scratch_root / "android-app"
        shutil.copytree(REPO_ROOT / "android-app", scratch_android)

        sealed_java_code = render_sealed_config_java(
            owner_hash=vault["owner_hash"],
            owner_spki_b64=vault["owner_pub_spki_b64"],
            relay_spki_pin=relay_pin,
            relay_next_spki_pin=relay_next_pin,
            queue_folder_hash=queue_folder_hash,
        )
        sealed_cfg_target = (
            scratch_android
            / "src"
            / "main"
            / "java"
            / "org"
            / "automatest"
            / "chaoscontrol"
            / "SealedConfig.java"
        )
        sealed_cfg_target.write_text(sealed_java_code, encoding="utf-8")

        # Audit scratch source: zero REPLACE_WITH_ placeholders, zero private keys
        for jf in scratch_android.rglob("*.java"):
            txt = jf.read_text(encoding="utf-8")
            if re.search(r"REPLACE_WITH_[A-Z0-9_]+", txt):
                raise RuntimeError(f"Unsealed placeholder leaked into scratch build file {jf.name}")
            if ("BEGIN " + "PRIVATE KEY") in txt or ("BEGIN EC " + "PRIVATE KEY") in txt:
                raise RuntimeError(f"Private key material leaked into scratch build file {jf.name}")

        javac_verified = _verify_javac_sealed_admission(scratch_android)

        can_build_apk = (
            _has_full_android_sdk()
            and not args.verify_only
            and not args.bundle_sealed_source
        )
        if can_build_apk:
            env = dict(os.environ)
            env["SIGNING_P12_PATH"] = str(ks_path)
            env["SIGNING_KS_PASS"] = ks_pass
            env["OUTPUT_APK_PATH"] = str(output_apk)
            subprocess.run(
                ["bash", str(scratch_android / "build-apk.sh")],
                cwd=str(scratch_android),
                env=env,
                check=True,
            )
            os.chmod(output_apk, 0o600)
            emitted_artifacts.append(output_apk)
            built_signed_apk = True
        else:
            bundle_stem = output_apk.stem if output_apk.suffix == ".apk" else output_apk.name
            bundle_path = out_dir / f"{bundle_stem}-sealed-source.tar.gz"
            fd = os.open(bundle_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.close(fd)
            with tarfile.open(bundle_path, "w:gz") as tf:
                tf.add(scratch_android, arcname="android-app")
            os.chmod(bundle_path, 0o600)
            emitted_artifacts.append(bundle_path)

            sealed_preview_path = out_dir / "SealedConfig.sealed.java"
            _write_0600(sealed_preview_path, sealed_java_code)
            emitted_artifacts.append(sealed_preview_path)

    sha256sums_path = out_dir / "SHA256SUMS.txt"
    sum_lines = [f"{_sha256_file(art)}  {art.name}" for art in emitted_artifacts]
    _write_0600(sha256sums_path, "\n".join(sum_lines) + "\n")

    # Step 4: Write 0600 gemini-setup-card.md + print 3-step Quick Connect summary
    setup_card_path = (
        Path(args.setup_card_path).expanduser().resolve()
        if args.setup_card_path
        else (secrets_dir.parent / "gemini-setup-card.md")
    )
    queue_line = args.drive_queue_id or "<set-your-private-drive-queue-folder-id>"
    results_line = args.drive_results_id or "<set-your-private-drive-results-folder-id>"
    setup_card_md = (
        "# ChaosControl v2.0.0 — Sealed Zero-Trust Gemini Setup Card\n\n"
        f"- **Owner Identity Digest (`PBKDF2-HMAC-SHA256`, 210k)**: `{vault['owner_hash']}`\n"
        f"- **Owner Signing Key ID (`SHA-256(SPKI)`)**: `{vault['kid']}`\n"
        f"- **Owner Public `ECDSA P-256` SPKI (`OWNER_ECDSA_SPKI_B64`)**: `{vault['owner_pub_spki_b64']}`\n"
        f"- **Relay Primary SPKI Pin**: `{relay_pin}`\n"
        f"- **Relay Standby (`next`) SPKI Pin**: `{relay_next_pin}`\n"
        f"- **Drive Queue Folder ID**: `{queue_line}`\n"
        f"- **Drive Results Folder ID**: `{results_line}`\n"
        f"- **Local Secrets Vault (`0700`)**: `{secrets_dir}`\n"
        f"- **Mobile Pairing Vault (`0600`, zero private signing key)**: `{mobile_vault_path}`\n\n"
        "## Seal & Dispatch a Zero-Trust Background Phone Task\n\n"
        "```bash\n"
        "./chaos-control seal-task \\\n"
        f"  --secrets-dir {secrets_dir} \\\n"
        "  --task-json '{\"steps\":[{\"cmd\":\"start_bg\"},{\"cmd\":\"tree\",\"max_nodes\":60}],\"stop_bg_on_complete\":true}' \\\n"
        "  --output /tmp/task-check.json\n"
        "```\n"
    )
    _write_0600(setup_card_path, setup_card_md)

    mode_label = (
        f"Signed Release APK -> {output_apk}"
        if built_signed_apk
        else f"Verified Sealed Source Bundle -> {emitted_artifacts[0]} (javac_verified={javac_verified})"
    )
    print("=== ChaosControl v2.0.0 Owner-Locked Seal Complete ===")
    print(f"  Pre-Packaging Security Self-Test : {len(self_test_results)}/6 PASSED")
    print(f"  Owner Key ID (SHA-256 SPKI)      : {vault['kid']}")
    print(f"  Owner PBKDF2-SHA256 (210k)       : {vault['owner_hash'][:16]}...{vault['owner_hash'][-8:]}")
    print(f"  Artifact                         : {mode_label}")
    print(f"  Checksums                        : {sha256sums_path}")
    print("\n3-Step Quick Connect:")
    print(f"  1. Install the sealed APK on your phone & grant Shizuku (uid 2000) once.")
    print(f"  2. Copy `{mobile_vault_path}` to your phone clipboard -> tap 'Paste Vault JSON' -> 'Start Gemini Relay'.")
    print(
        f"  3. (Optional Blind Relay Edge Guard) Set `OWNER_ECDSA_SPKI_B64={vault['owner_pub_spki_b64']}` on your relay; "
        f"your Gemini setup card is ready at `{setup_card_path}`."
    )
    return 0


def cmd_seal_task(args: argparse.Namespace) -> int:
    secrets_dir = Path(args.secrets_dir).expanduser().resolve()
    if not (secrets_dir / "owner_signing_key.pem").is_file():
        raise SystemExit(f"Vault not initialized in {secrets_dir}; run `init-and-seal` first.")
    vault = cc.generate_owner_vault(secrets_dir)
    task_dict = (
        json.loads(Path(args.task_file).read_text(encoding="utf-8"))
        if args.task_file
        else json.loads(args.task_json)
    )
    envelope = cc.seal_task_envelope(
        task_dict,
        vault,
        task_id=args.task_id,
        session_id=args.session_id,
        seq=args.seq,
        ttl_ms=args.ttl_ms,
        strict_cmd_check=True,
    )
    rendered = json.dumps(envelope, indent=2, sort_keys=True) + "\n"
    if args.output:
        out_p = Path(args.output).expanduser().resolve()
        _write_0600(out_p, rendered)
        print(f"Sealed ChaosEnvelope v2 ({envelope['task_id']}) -> {out_p}")
    else:
        sys.stdout.write(rendered)
    return 0


def cmd_self_test(args: argparse.Namespace) -> int:
    with tempfile.TemporaryDirectory() as td:
        vault = cc.generate_owner_vault(Path(td) / "secrets", owner_identifier="selftest@example.com")
        res = run_pre_packaging_security_self_test(vault)
        print(json.dumps({"ok": True, "checks": res}, indent=2, sort_keys=True))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="chaos-control",
        description="ChaosControl v2.0.0 Zero-Trust Owner-Locked APK Builder & Envelope Sealer",
    )
    sub = p.add_subparsers(dest="subcmd", required=True)

    p_init = sub.add_parser(
        "init-and-seal",
        help="Generate persistent 0600 owner vault, run 6 security self-tests, and build owner-sealed APK/bundle.",
    )
    p_init.add_argument("--owner-email", required=True, help="Owner Google account email (PBKDF2-hashed; never stored raw)")
    p_init.add_argument("--drive-queue-id", default="", help="Optional private Google Drive queue folder ID")
    p_init.add_argument("--drive-results-id", default="", help="Optional private Google Drive results folder ID")
    p_init.add_argument("--relay-spki-pin", default="", help="Optional 64-char SHA-256 hex leaf SPKI pin of relay")
    p_init.add_argument("--relay-next-spki-pin", default="", help="Optional 64-char SHA-256 hex standby rotation SPKI pin")
    p_init.add_argument("--relay-url", default="https://chaos-control-relay.onrender.com", help="HTTPS URL of relay")
    p_init.add_argument(
        "--secrets-dir",
        default=str(Path.home() / ".chaos-control" / "secrets"),
        help="0700 directory for persistent 0600 keys and RSA-4096 keystore",
    )
    p_init.add_argument(
        "--output",
        default="dist/chaos-control-sealed.apk",
        help="Destination path for sealed signed APK (or bundle base path)",
    )
    p_init.add_argument(
        "--setup-card-path",
        default="",
        help="Optional output path for 0600 gemini-setup-card.md (defaults to <secrets-dir>/../gemini-setup-card.md)",
    )
    p_init.add_argument(
        "--bundle-sealed-source",
        action="store_true",
        help="Emit verified sealed Android source archive + SHA256SUMS.txt without running aapt2/d8",
    )
    p_init.add_argument(
        "--verify-only",
        action="store_true",
        help="Verify 0700/0600 vault generation, 6 security self-tests, and scratch SealedConfig compilation without invoking Android SDK",
    )

    p_seal = sub.add_parser("seal-task", help="Encrypt and sign a task JSON into a ChaosEnvelope v2.")
    src_grp = p_seal.add_mutually_exclusive_group(required=True)
    src_grp.add_argument("--task-json", help="Inline JSON string of task dict")
    src_grp.add_argument("--task-file", help="Path to plaintext task JSON file")
    p_seal.add_argument(
        "--secrets-dir",
        default=str(Path.home() / ".chaos-control" / "secrets"),
        help="Path to 0700 owner secrets vault",
    )
    p_seal.add_argument("--task-id", default=None)
    p_seal.add_argument("--session-id", default="default")
    p_seal.add_argument("--seq", type=int, default=1)
    p_seal.add_argument("--ttl-ms", type=int, default=120_000)
    p_seal.add_argument("--output", default="", help="Optional 0600 output file path")

    sub.add_parser("self-test", help="Run standalone 6-check ChaosEnvelope v2 cryptographic self-test.")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.subcmd == "init-and-seal":
        return cmd_init_and_seal(args)
    if args.subcmd == "seal-task":
        return cmd_seal_task(args)
    if args.subcmd == "self-test":
        return cmd_self_test(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
