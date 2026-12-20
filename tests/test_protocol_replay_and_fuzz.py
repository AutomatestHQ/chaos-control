#!/usr/bin/env python3
"""Deterministic replay and fuzz harness for envelopes, leases, Macro DSL, and Java JSON (#101)."""

from __future__ import annotations

import base64
import json
import math
import random
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from core.risk_gate import classify_step_risk  # noqa: E402
from security import chaos_crypto as cc  # noqa: E402

SEED = 20261220
CASES_PER_PARSER = 1000
JAVA_DIR = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol"

_JSON_FUZZ_HARNESS = r"""
package org.automatest.chaoscontrol;

import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import org.automatest.chaoscontrol.ShaftMcpMobileAdapter;

public final class JsonFuzzHarness {
    public static void main(String[] args) throws Exception {
        Method verifierParse = Class.forName(
            "org.automatest.chaoscontrol.ChaosEnvelopeVerifier$VerifierJson"
        ).getDeclaredMethod("parse", String.class);
        verifierParse.setAccessible(true);
        int accepted = 0;
        int rejected = 0;
        for (String line : Files.readAllLines(Path.of(args[0]), StandardCharsets.US_ASCII)) {
            if (line.isEmpty()) {
                continue;
            }
            String raw = new String(Base64.getDecoder().decode(line), StandardCharsets.UTF_8);
            for (int which = 0; which < 2; which++) {
                try {
                    if (which == 0) {
                        verifierParse.invoke(null, raw);
                    } else {
                        ShaftMcpMobileAdapter.MiniJson.parse(raw);
                    }
                    accepted++;
                } catch (Throwable t) {
                    Throwable cur = t;
                    while (cur.getCause() != null && cur != cur.getCause()) {
                        cur = cur.getCause();
                    }
                    if (cur instanceof IllegalArgumentException || cur instanceof NumberFormatException) {
                        rejected++;
                    } else {
                        System.err.println("UNEXPECTED " + cur.getClass().getName() + ": " + cur.getMessage());
                        System.exit(2);
                    }
                }
            }
        }
        System.out.println("JSON_FUZZ_OK accepted=" + accepted + " rejected=" + rejected);
    }
}
"""


def _mutate_bytes(rng: random.Random, src: bytes) -> bytes:
    if not src:
        return bytes([rng.randrange(256)])
    buf = bytearray(src)
    kind = rng.randrange(5)
    if kind == 0:
        buf[rng.randrange(len(buf))] ^= 1 << rng.randrange(8)
    elif kind == 1:
        cut = rng.randrange(len(buf))
        buf = buf[:cut]
    elif kind == 2:
        buf.extend(rng.randrange(256) for _ in range(rng.randint(1, 8)))
    elif kind == 3:
        idx = rng.randrange(len(buf))
        buf[idx] = (buf[idx] + 1 + rng.randrange(255)) % 256
    else:
        buf = buf[::-1]
        if bytes(buf) == src and len(buf) > 1:
            buf[0] ^= 0x01
    mutated = bytes(buf)
    if mutated == src:
        mutated = src[:-1] + bytes([(src[-1] ^ 0x01)]) if src else b"\x00"
    return mutated


class ProtocolReplayAndFuzzTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rng = random.Random(SEED)
        cls._td = tempfile.TemporaryDirectory()
        cls.vault = cc.generate_owner_vault(
            Path(cls._td.name) / "secrets",
            owner_identifier="owner@example.com",
            backend="stdlib",
        )
        cls.priv, cls.spki = cc.generate_p256_keypair(backend="stdlib")
        cls.sig = cc.ecdsa_p256_sign(cls.priv, b"fuzz-seed-message", backend="stdlib")
        cls.now_ms = 1_800_000_000_000
        cls.env_v2 = cc.seal_task_envelope(
            {"steps": [{"cmd": "ping"}]},
            cls.vault,
            task_id="task-fuzz-v2",
            session_id="sess-fuzz",
            seq=1,
            now_ms=cls.now_ms,
            backend="stdlib",
        )
        _, device_spki = cc.generate_p256_keypair(backend="stdlib")
        cls.device_pin = cc.spki_sha256_hex(device_spki)
        cls.env_v3 = cc.seal_task_envelope_v3(
            {"steps": [{"cmd": "ping"}]},
            cls.vault,
            target_nickname="lab-phone",
            target_slot="mobile",
            target_device_spki_sha256=cls.device_pin,
            batch_preauthorized=False,
            task_id="task-fuzz-v3",
            session_id="sess-fuzz",
            seq=1,
            now_ms=cls.now_ms,
            strict_cmd_check=True,
            backend="stdlib",
            phase="INVESTIGATE",
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._td.cleanup()

    def _fail(self, msg: str) -> None:
        self.fail(f"{msg} (FUZZ_SEED={SEED})")

    def test_der_spki_and_signature_mutations_fail_closed(self) -> None:
        rng = random.Random(SEED)
        rejected = 0
        for i in range(CASES_PER_PARSER):
            bad_sig = _mutate_bytes(rng, self.sig)
            bad_spki = _mutate_bytes(rng, self.spki)
            try:
                ok_sig = cc.ecdsa_p256_verify(self.spki, b"fuzz-seed-message", bad_sig, backend="stdlib")
                ok_key = cc.ecdsa_p256_verify(bad_spki, b"fuzz-seed-message", self.sig, backend="stdlib")
            except Exception as exc:  # noqa: BLE001 - harness must surface unexpected types
                self._fail(f"DER case {i} raised {type(exc).__name__}: {exc}")
            if ok_sig or ok_key:
                # A mutation can theoretically collide; require the verifier to stay boolean and not accept garbage blindly.
                if bad_sig != self.sig and ok_sig:
                    self._fail(f"mutated signature accepted at case {i}")
                if bad_spki != self.spki and ok_key:
                    self._fail(f"mutated SPKI accepted at case {i}")
            else:
                rejected += 1
        self.assertGreaterEqual(rejected, CASES_PER_PARSER - 2)

    def test_envelope_replay_and_epoch_bounds(self) -> None:
        rng = random.Random(SEED + 1)
        guard = cc.GenerationEpochGuard(initial_epoch=3)
        cache = cc.BoundedReplayCache()
        opened = cc.open_and_verify_envelope(
            dict(self.env_v2),
            self.vault["owner_pub_spki_b64"],
            self.vault["e2ee_master_key"],
            self.vault["owner_hash"],
            cache,
            now_ms=self.now_ms,
            backend="stdlib",
        )
        self.assertEqual(opened["steps"][0]["cmd"], "ping")
        with self.assertRaises(cc.ChaosSecurityError):
            cc.open_and_verify_envelope(
                dict(self.env_v2),
                self.vault["owner_pub_spki_b64"],
                self.vault["e2ee_master_key"],
                self.vault["owner_hash"],
                cache,
                now_ms=self.now_ms,
                backend="stdlib",
            )

        expires_at = int(self.env_v2["expires_at_ms"])
        issued_at = int(self.env_v2["issued_at_ms"])
        for now_ms, expect_ok in (
            (expires_at, True),
            (expires_at + 1, False),
            (issued_at - 30_000, True),
            (issued_at - 30_001, False),
        ):
            try:
                cc.verify_envelope_signature_only(
                    dict(self.env_v2),
                    self.vault["owner_pub_spki_b64"],
                    expected_owner_hash=self.vault["owner_hash"],
                    now_ms=now_ms,
                    backend="stdlib",
                )
                accepted = True
            except cc.ChaosSecurityError:
                accepted = False
            if accepted != expect_ok:
                self._fail(f"TTL/skew boundary now_ms={now_ms} accepted={accepted}")

        rejects = 0
        for i in range(CASES_PER_PARSER):
            env = dict(self.env_v2)
            mode = i % 6
            optional_accept = False
            now_ms = self.now_ms
            if mode == 0:
                env["seq"] = 0
            elif mode == 1:
                env["seq"] = rng.choice([True, False, 1.5, "1", None])
            elif mode == 2:
                env["expires_at_ms"] = rng.choice(
                    [issued_at, issued_at - 1, issued_at + 300_001, expires_at + 1]
                )
            elif mode == 3:
                env["sig_b64"] = base64.b64encode(
                    _mutate_bytes(rng, base64.b64decode(env["sig_b64"]))
                ).decode("ascii")
            elif mode == 4:
                env["task_id"] = "task-fuzz-tampered"
                now_ms = self.now_ms + rng.choice([-30_001, 300_001])
            else:
                popped = rng.choice(list(env.keys()))
                env.pop(popped, None)
                optional_accept = popped == "version"
            try:
                cc.verify_envelope_signature_only(
                    env,
                    self.vault["owner_pub_spki_b64"],
                    expected_owner_hash=self.vault["owner_hash"],
                    now_ms=now_ms,
                    backend="stdlib",
                )
            except (cc.ChaosSecurityError, KeyError, TypeError, ValueError):
                rejects += 1
            except Exception as exc:  # noqa: BLE001
                self._fail(f"envelope case {i} raised {type(exc).__name__}: {exc}")
            else:
                if not optional_accept:
                    self._fail(f"mutated envelope accepted at case {i} mode {mode}")

            epoch = rng.choice([True, False, float("nan"), float("inf"), -1, 0, 1, 2, 3, 4, 3.0, "3"])
            try:
                guard.validate_step({"generation_epoch": epoch})
                if isinstance(epoch, bool) or (isinstance(epoch, float) and (not math.isfinite(epoch) or not float(epoch).is_integer())):
                    self._fail(f"accepted illegal epoch {epoch!r}")
                if isinstance(epoch, int) and epoch < guard.current():
                    self._fail(f"accepted stale epoch {epoch}")
            except cc.ChaosSecurityError:
                pass
            except Exception as exc:  # noqa: BLE001
                self._fail(f"epoch case {i} raised {type(exc).__name__}: {exc}")
        self.assertGreaterEqual(rejects, CASES_PER_PARSER - 40)

        ttl_edge = dict(self.env_v3)
        try:
            cc.open_and_verify_envelope_v3(
                ttl_edge,
                self.vault["owner_pub_spki_b64"],
                self.vault["e2ee_master_key"],
                self.vault["owner_hash"],
                cc.BoundedReplayCache(),
                expected_target_nickname="lab-phone",
                expected_target_slot="mobile",
                expected_device_spki_sha256=self.device_pin,
                now_ms=self.now_ms,
                backend="stdlib",
            )
        except Exception as exc:  # noqa: BLE001
            self._fail(f"valid v3 envelope rejected: {type(exc).__name__}: {exc}")

    def test_macro_dsl_nested_payloads_fail_closed_quickly(self) -> None:
        rng = random.Random(SEED + 2)
        started = time.perf_counter()
        for i in range(CASES_PER_PARSER):
            depth = rng.randint(1, 24)
            node: dict = {"cmd": rng.choice(["ping", "tap", "cli.exec_scoped", "unknown.macro"])}
            cur = node
            for _ in range(depth):
                child = {"text": "x" * rng.randint(0, 40), "cmd": "ping"}
                cur["params"] = child
                cur = child
            if i % 17 == 0:
                node["confirm_risky"] = True
            try:
                result = classify_step_risk(node)
                self.assertIn(result.get("risk_tier"), ("none", "low", "high", "critical"))
            except (TypeError, ValueError, cc.ChaosSecurityError):
                pass
            except RecursionError:
                self._fail(f"risk_gate recursion at case {i}")
            except Exception as exc:  # noqa: BLE001
                self._fail(f"risk_gate case {i} raised {type(exc).__name__}: {exc}")
        self.assertLess(time.perf_counter() - started, 5.0)

    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK 17 required")
    def test_java_json_parsers_reject_malformed_inputs(self) -> None:
        rng = random.Random(SEED + 3)
        alphabet = list("{}[]\",:\\u0123456789truefalsn+-eE. \t\n")
        cases = [
            "",
            "{",
            "[",
            '{"a":1',
            '"\\u12"',
            '"\\uD800"',
            '"\\uZZZZ"',
            "1" * 400,
            "[" * 80 + "]" * 80,
            '{"a":' + "[" * 40 + "1" + "]" * 40 + "}",
            '"\\uDEAD\\uBEEF"',
            "null",
            "true",
            '{"a":1} trailing',
        ]
        while len(cases) < CASES_PER_PARSER:
            n = rng.randint(0, 48)
            cases.append("".join(rng.choice(alphabet) for _ in range(n)))

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            harness_dir = td_p / "org" / "automatest" / "chaoscontrol"
            harness_dir.mkdir(parents=True)
            harness = harness_dir / "JsonFuzzHarness.java"
            harness.write_text(_JSON_FUZZ_HARNESS, encoding="utf-8")
            classes = td_p / "classes"
            classes.mkdir()
            stubs = td_p / "stubs" / "org" / "json"
            stubs.mkdir(parents=True)
            (stubs / "JSONObject.java").write_text(
                "package org.json; public class JSONObject {"
                " public JSONObject() {} public JSONObject(String s) {}"
                " public boolean has(String k) { return false; }"
                " public int optInt(String k, int d) { return d; }"
                " public long getLong(String k) { return 0L; }"
                " public String getString(String k) { return \"\"; }"
                " public String optString(String k, String d) { return d; }"
                " public JSONObject optJSONObject(String k) { return null; }"
                " public JSONArray optJSONArray(String k) { return null; }"
                " public JSONArray getJSONArray(String k) { return null; }"
                " public java.util.Iterator<String> keys() { return java.util.Collections.emptyIterator(); }"
                " public Object opt(String k) { return null; }"
                " }",
                encoding="utf-8",
            )
            (stubs / "JSONArray.java").write_text(
                "package org.json; public class JSONArray {"
                " public int length() { return 0; }"
                " public JSONObject optJSONObject(int i) { return null; }"
                " public Object opt(int i) { return null; }"
                " }",
                encoding="utf-8",
            )
            comp = subprocess.run(
                [
                    "javac",
                    "-J-XX:TieredStopAtLevel=1",
                    "-proc:none",
                    "--release",
                    "17",
                    "-encoding",
                    "UTF-8",
                    "-d",
                    str(classes),
                    str(stubs / "JSONObject.java"),
                    str(stubs / "JSONArray.java"),
                    str(JAVA_DIR / "SealedConfig.java"),
                    str(JAVA_DIR / "SwipeValidator.java"),
                    str(JAVA_DIR / "ChaosEnvelopeVerifier.java"),
                    str(JAVA_DIR / "ShaftMcpMobileAdapter.java"),
                    str(harness),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(comp.returncode, 0, msg=comp.stderr)
            case_file = td_p / "cases.b64"
            case_file.write_text(
                "\n".join(base64.b64encode(c.encode("utf-8")).decode("ascii") for c in cases) + "\n",
                encoding="ascii",
            )
            started = time.perf_counter()
            run = subprocess.run(
                ["java", "-cp", str(classes), "org.automatest.chaoscontrol.JsonFuzzHarness", str(case_file)],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(run.returncode, 0, msg=f"FUZZ_SEED={SEED}\n{run.stderr}\n{run.stdout}")
            self.assertIn("JSON_FUZZ_OK", run.stdout)
            self.assertLess(time.perf_counter() - started, 5.0)


if __name__ == "__main__":
    print(f"FUZZ_SEED={SEED}", file=sys.stderr)
    unittest.main()
