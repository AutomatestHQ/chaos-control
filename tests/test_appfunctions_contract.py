#!/usr/bin/env python3
"""Tests for additive opt-in API 36+ AppFunctionsContract (#99)."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from core.device_registry import build_device_capabilities, build_device_guide

REPO_ROOT = Path(__file__).resolve().parents[1]
CONTRACT_JAVA = (
    REPO_ROOT
    / "android-app/src/main/java/org/automatest/chaoscontrol/AppFunctionsContract.java"
)
MANIFEST_XML = REPO_ROOT / "android-app/src/main/AndroidManifest.xml"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

_JAVA_HARNESS = r"""
import java.util.Map;
import org.automatest.chaoscontrol.AppFunctionsContract;

public final class AppFunctionsContractHarness {
    private static void check(boolean cond, String msg) {
        if (!cond) {
            throw new AssertionError(msg);
        }
    }

    private static void expectDenied(
            int sdkInt,
            boolean optIn,
            boolean policyAllowed,
            boolean validLease,
            int approvalsUsed,
            String expectedToken) {
        try {
            AppFunctionsContract.requireDispatchAllowed(
                    sdkInt, optIn, policyAllowed, validLease, approvalsUsed);
            throw new AssertionError("Expected SecurityException: " + expectedToken);
        } catch (SecurityException ex) {
            check(ex.getMessage() != null && ex.getMessage().contains(expectedToken),
                    "Unexpected message for " + expectedToken + ": " + ex.getMessage());
        }
    }

    public static void main(String[] args) {
        check(AppFunctionsContract.MIN_API_LEVEL == 36, "MIN_API_LEVEL");
        check(!AppFunctionsContract.ENABLED_BY_DEFAULT, "ENABLED_BY_DEFAULT");
        check("additive_opt_in".equals(AppFunctionsContract.MODE), "MODE");
        check(AppFunctionsContract.MAX_APPROVALS == 1, "MAX_APPROVALS");

        for (int sdk : new int[]{-1, 0, 30, 31, 32, 33, 34, 35}) {
            check(!AppFunctionsContract.isSupported(sdk), "unsupported sdk " + sdk);
            check(!AppFunctionsContract.isEnabled(false, sdk), "disabled false sdk " + sdk);
            check(!AppFunctionsContract.isEnabled(true, sdk), "disabled true sdk " + sdk);
            expectDenied(sdk, true, true, true, 1, "APP_FUNCTIONS_UNSUPPORTED_API");
        }

        for (int sdk : new int[]{36, 37}) {
            check(AppFunctionsContract.isSupported(sdk), "supported sdk " + sdk);
            check(!AppFunctionsContract.isEnabled(false, sdk), "default off sdk " + sdk);
            check(AppFunctionsContract.isEnabled(true, sdk), "opt-in on sdk " + sdk);
            expectDenied(sdk, false, true, true, 1, "APP_FUNCTIONS_OPT_IN_REQUIRED");
            expectDenied(sdk, true, false, true, 1, "APP_FUNCTIONS_OWNER_POLICY_DENIED");
            expectDenied(sdk, true, true, false, 1, "APP_FUNCTIONS_APPROVAL_LEASE_REQUIRED");
            for (int used : new int[]{Integer.MIN_VALUE, -1, 0, 2, Integer.MAX_VALUE}) {
                expectDenied(sdk, true, true, true, used, "APP_FUNCTIONS_APPROVAL_BUDGET_INVALID");
            }
            AppFunctionsContract.requireDispatchAllowed(sdk, true, true, true, 1);
        }

        Map<String, Object> desc = AppFunctionsContract.descriptorMap();
        boolean immutable = false;
        try {
            desc.put("x", 1);
        } catch (UnsupportedOperationException expected) {
            immutable = true;
        }
        check(immutable, "descriptorMap must be unmodifiable");
        check(desc.size() == 7, "descriptor size");

        StringBuilder json = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, Object> entry : desc.entrySet()) {
            if (!first) {
                json.append(',');
            }
            first = false;
            json.append('"').append(entry.getKey()).append("\":");
            Object val = entry.getValue();
            if (val instanceof String) {
                json.append('"').append(val).append('"');
            } else {
                json.append(val);
            }
        }
        json.append('}');
        System.out.println(json);
    }
}
"""


class TestAppFunctionsContract(unittest.TestCase):
    def test_java_source_pure_jdk17_no_android_or_external_imports(self) -> None:
        src = CONTRACT_JAVA.read_text(encoding="utf-8")
        imports = re.findall(r"^\s*import\s+([^;]+);", src, flags=re.MULTILINE)
        self.assertTrue(imports)
        for imp in imports:
            self.assertTrue(
                imp.startswith("java."),
                f"AppFunctionsContract.java must only import java.*, got {imp}",
            )

    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK 17 required")
    def test_java_contract_matrix_and_registry_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "classes"
            out_dir.mkdir()
            harness = Path(td) / "AppFunctionsContractHarness.java"
            harness.write_text(_JAVA_HARNESS, encoding="utf-8")

            comp = subprocess.run(
                [
                    "javac",
                    "--release",
                    "17",
                    "-encoding",
                    "UTF-8",
                    "-d",
                    str(out_dir),
                    str(CONTRACT_JAVA),
                    str(harness),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(comp.returncode, 0, msg=f"javac failed:\n{comp.stderr}\n{comp.stdout}")

            run = subprocess.run(
                ["java", "-cp", str(out_dir), "AppFunctionsContractHarness"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run.returncode, 0, msg=f"java failed:\n{run.stderr}\n{run.stdout}")
            java_desc = json.loads(run.stdout.strip())

        mobile_caps = build_device_capabilities(slot="mobile", platform="android")
        self.assertEqual(
            mobile_caps["app_functions_note"],
            "API 31-35 uses Shizuku/a11y core; API 36+ androidx.appfunctions is additive evaluation only.",
        )
        self.assertEqual(mobile_caps["app_functions_contract"], java_desc)
        self.assertEqual(
            build_device_capabilities(slot="mobile")["app_functions_contract"],
            java_desc,
        )
        self.assertFalse(mobile_caps["app_functions_contract"]["default_enabled"])
        self.assertFalse(mobile_caps["app_functions_contract"]["bypasses_owner_policy"])
        self.assertFalse(mobile_caps["app_functions_contract"]["bypasses_approval_lease"])
        self.assertEqual(mobile_caps["app_functions_contract"]["min_api_level"], 36)
        self.assertEqual(mobile_caps["app_functions_contract"]["max_approvals"], 1)

        # Optional field omitted on non-Android profiles; backwards-compat note preserved.
        ios_caps = build_device_capabilities(slot="mobile", platform="ios")
        self.assertNotIn("app_functions_contract", ios_caps)
        self.assertIn("androidx.appfunctions", ios_caps["app_functions_note"])

        desktop_caps = build_device_capabilities(slot="desktop", platform="linux")
        self.assertNotIn("app_functions_contract", desktop_caps)
        self.assertIn("AT-SPI2", desktop_caps["app_functions_note"])

        guide = build_device_guide(slot="mobile", platform="android")
        self.assertIn(mobile_caps["app_functions_note"], guide)

    def test_android_manifest_min_target_sdk_unchanged(self) -> None:
        root = ET.parse(MANIFEST_XML).getroot()
        uses_sdk = root.find("uses-sdk")
        self.assertIsNotNone(uses_sdk)
        assert uses_sdk is not None
        self.assertEqual(uses_sdk.attrib.get(f"{ANDROID_NS}minSdkVersion"), "31")
        self.assertEqual(uses_sdk.attrib.get(f"{ANDROID_NS}targetSdkVersion"), "35")


if __name__ == "__main__":
    unittest.main()
