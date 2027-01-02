"""Regression tests for MOB-19: Python/Android selector alias parity."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from core.tool_registry import TOOLS_BY_NAME

REPO_ROOT = Path(__file__).resolve().parents[1]
JAVA_FILE = REPO_ROOT / "android-app/src/main/java/org/automatest/chaoscontrol/ChaosBgUserService.java"


class TestMob19SelectorAliases(unittest.TestCase):
    def test_tool_registry_declares_all_selector_aliases(self) -> None:
        expected_shared = {
            "text",
            "target",
            "content_desc",
            "desc",
            "resource_id",
            "node_ref",
            "ref",
            "max_nodes",
        }
        scroll_props = set(TOOLS_BY_NAME["ui.scroll_until_visible"].parameters["properties"].keys())
        tap_props = set(TOOLS_BY_NAME["ui.if_present_tap"].parameters["properties"].keys())

        self.assertTrue(expected_shared.issubset(scroll_props), f"Missing on scroll: {expected_shared - scroll_props}")
        self.assertTrue(expected_shared.issubset(tap_props), f"Missing on tap: {expected_shared - tap_props}")
        self.assertIn("exact", tap_props)

    def test_java_source_uses_resolve_aliased_strict_selector(self) -> None:
        src = JAVA_FILE.read_text(encoding="utf-8")
        self.assertIn(
            "static String resolveAliasedStrictSelector(JSONObject req, String primaryKey, String aliasKey)",
            src,
        )
        self.assertEqual(src.count('resolveAliasedStrictSelector(req, "content_desc", "desc")'), 2)
        self.assertEqual(src.count('resolveAliasedStrictSelector(req, "node_ref", "ref")'), 2)

    @unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "javac/java not installed")
    def test_java_resolve_aliased_strict_selector_behavior(self) -> None:
        src = JAVA_FILE.read_text(encoding="utf-8")
        start = src.index("static String resolveAliasedStrictSelector(")
        brace_start = src.index("{", start)
        depth = 0
        end = -1
        for i in range(brace_start, len(src)):
            if src[i] == "{":
                depth += 1
            elif src[i] == "}":
                depth -= 1
                if depth == 0:
                    end = i + 1
                    break
        self.assertGreater(end, start, "Could not extract resolveAliasedStrictSelector method body")
        extracted_method = src[start:end]

        harness = f"""
import java.util.HashMap;
import java.util.Map;

public class SelectorAliasHarness {{
    static class JSONObject {{
        private final Map<String, Object> data = new HashMap<>();
        JSONObject put(String k, Object v) {{ data.put(k, v); return this; }}
        boolean has(String k) {{ return data.containsKey(k); }}
        boolean isNull(String k) {{ return !data.containsKey(k) || data.get(k) == null; }}
        Object opt(String k) {{ return data.get(k); }}
    }}

    static String safeTrim(String s) {{ return s == null ? "" : s.trim(); }}

    static String optStrictString(JSONObject req, String key) {{
        if (req == null || !req.has(key) || req.isNull(key)) return "";
        Object raw = req.opt(key);
        if (!(raw instanceof String)) {{
            throw new IllegalArgumentException("INVALID_SELECTOR: '" + key + "' must be a string");
        }}
        return (String) raw;
    }}

    {extracted_method}

    private static void eq(String expected, String actual, String label) {{
        if (!expected.equals(actual)) {{
            throw new AssertionError(label + ": expected='" + expected + "' actual='" + actual + "'");
        }}
    }}

    public static void main(String[] args) {{
        eq("Share", resolveAliasedStrictSelector(new JSONObject().put("desc", "Share"), "content_desc", "desc"), "desc only");
        eq("Share", resolveAliasedStrictSelector(new JSONObject().put("content_desc", "Share"), "content_desc", "desc"), "content_desc only");
        eq("n12", resolveAliasedStrictSelector(new JSONObject().put("ref", "n12"), "node_ref", "ref"), "ref only");
        eq("n12", resolveAliasedStrictSelector(new JSONObject().put("node_ref", "n12"), "node_ref", "ref"), "node_ref only");
        eq("Share", resolveAliasedStrictSelector(new JSONObject().put("content_desc", "Share").put("desc", "Share"), "content_desc", "desc"), "identical dual");
        eq("Share", resolveAliasedStrictSelector(new JSONObject().put("content_desc", "   ").put("desc", "Share"), "content_desc", "desc"), "blank primary");
        eq("Share", resolveAliasedStrictSelector(new JSONObject().put("content_desc", "Share").put("desc", "   "), "content_desc", "desc"), "blank alias");
        eq("", resolveAliasedStrictSelector(new JSONObject(), "content_desc", "desc"), "neither set");
        try {{
            resolveAliasedStrictSelector(new JSONObject().put("content_desc", "Share").put("desc", "Save"), "content_desc", "desc");
            throw new AssertionError("Expected IllegalArgumentException for conflicting aliases");
        }} catch (IllegalArgumentException expected) {{
            String msg = expected.getMessage();
            if (!msg.contains("content_desc") || !msg.contains("desc")) {{
                throw new AssertionError("Unexpected conflict message: " + msg);
            }}
        }}
        try {{
            resolveAliasedStrictSelector(new JSONObject().put("content_desc", "Share").put("desc", " Share "), "content_desc", "desc");
            throw new AssertionError("Expected IllegalArgumentException for whitespace-mismatch conflict");
        }} catch (IllegalArgumentException expected) {{
            // expected
        }}
        try {{
            resolveAliasedStrictSelector(new JSONObject().put("desc", 123), "content_desc", "desc");
            throw new AssertionError("Expected IllegalArgumentException for non-string alias");
        }} catch (IllegalArgumentException expected) {{
            // expected
        }}
        System.out.println("HARNESS_OK");
    }}
}}
"""
        with tempfile.TemporaryDirectory() as tmp:
            java_path = Path(tmp) / "SelectorAliasHarness.java"
            java_path.write_text(harness, encoding="utf-8")
            comp = subprocess.run(["javac", str(java_path)], capture_output=True, text=True, check=False)
            self.assertEqual(comp.returncode, 0, f"javac failed: {comp.stderr}")
            run = subprocess.run(["java", "-cp", tmp, "SelectorAliasHarness"], capture_output=True, text=True, check=False)
            self.assertEqual(run.returncode, 0, f"java failed: {run.stderr}")
            self.assertIn("HARNESS_OK", run.stdout)


if __name__ == "__main__":
    unittest.main()
