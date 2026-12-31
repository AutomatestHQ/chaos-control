#!/usr/bin/env python3
"""Lightweight zero-SDK CI check compiling pure-JDK and stubbed Android Java sources (--release 17)."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ANDROID_IMPORT_RE = re.compile(r"^import\s+(?:android|rikka|org\.json)\.", re.M)

STUB_FILES: dict[str, str] = {
    "android/content/BroadcastReceiver.java": (
        "package android.content;\n"
        "public abstract class BroadcastReceiver {\n"
        "    public abstract void onReceive(Context context, Intent intent);\n"
        "}\n"
    ),
    "android/content/SharedPreferences.java": (
        "package android.content;\n"
        "public interface SharedPreferences {\n"
        "    interface Editor {\n"
        "        Editor putString(String key, String value);\n"
        "        Editor putBoolean(String key, boolean value);\n"
        "        default Editor putLong(String key, long value) { return this; }\n"
        "        void apply();\n"
        "    }\n"
        "    String getString(String key, String defValue);\n"
        "    boolean getBoolean(String key, boolean defValue);\n"
        "    default long getLong(String key, long defValue) { return defValue; }\n"
        "    Editor edit();\n"
        "}\n"
    ),
    "android/content/Context.java": (
        "package android.content;\n"
        "public abstract class Context {\n"
        "    public static final int MODE_PRIVATE = 0;\n"
        "    public Context getApplicationContext() { return this; }\n"
        "    public abstract SharedPreferences getSharedPreferences(String name, int mode);\n"
        "    public ComponentName startForegroundService(Intent service) { return null; }\n"
        "}\n"
    ),
    "android/content/ComponentName.java": (
        "package android.content;\n"
        "public class ComponentName {}\n"
    ),
    "android/content/Intent.java": (
        "package android.content;\n"
        "public class Intent {\n"
        "    public static final String ACTION_MY_PACKAGE_REPLACED = \"android.intent.action.MY_PACKAGE_REPLACED\";\n"
        "    public static final String ACTION_BOOT_COMPLETED = \"android.intent.action.BOOT_COMPLETED\";\n"
        "    private String action;\n"
        "    public Intent() {}\n"
        "    public Intent(Context packageContext, Class<?> cls) {}\n"
        "    public String getAction() { return action; }\n"
        "    public Intent setAction(String action) { this.action = action; return this; }\n"
        "}\n"
    ),
    "android/util/Log.java": (
        "package android.util;\n"
        "public final class Log {\n"
        "    public static int w(String tag, String msg) { return 0; }\n"
        "}\n"
    ),
    "org/json/JSONException.java": (
        "package org.json;\n"
        "public class JSONException extends Exception {\n"
        "    public JSONException(String message) { super(message); }\n"
        "}\n"
    ),
    "org/json/JSONArray.java": (
        "package org.json;\n"
        "import java.util.ArrayList;\n"
        "import java.util.List;\n"
        "public class JSONArray {\n"
        "    private final List<Object> items = new ArrayList<>();\n"
        "    public int length() { return items.size(); }\n"
        "    public JSONArray put(Object v) { items.add(v); return this; }\n"
        "    public Object opt(int i) { return (i >= 0 && i < items.size()) ? items.get(i) : null; }\n"
        "    public JSONObject optJSONObject(int i) {\n"
        "        Object v = opt(i);\n"
        "        return (v instanceof JSONObject) ? (JSONObject) v : null;\n"
        "    }\n"
        "    public JSONObject getJSONObject(int i) throws JSONException {\n"
        "        JSONObject o = optJSONObject(i);\n"
        "        if (o == null) throw new JSONException(\"not JSONObject\");\n"
        "        return o;\n"
        "    }\n"
        "    public String optString(int i, String d) {\n"
        "        Object v = opt(i);\n"
        "        return v == null ? d : String.valueOf(v);\n"
        "    }\n"
        "}\n"
    ),
    "org/json/JSONObject.java": (
        "package org.json;\n"
        "import java.util.Iterator;\n"
        "import java.util.LinkedHashMap;\n"
        "import java.util.Map;\n"
        "public class JSONObject {\n"
        "    private final Map<String, Object> map = new LinkedHashMap<>();\n"
        "    public JSONObject() {}\n"
        "    public JSONObject(String raw) throws JSONException {}\n"
        "    public boolean has(String k) { return map.containsKey(k); }\n"
        "    public boolean isNull(String k) { return map.get(k) == null; }\n"
        "    public Iterator<String> keys() { return map.keySet().iterator(); }\n"
        "    public Object opt(String k) { return map.get(k); }\n"
        "    public Object get(String k) throws JSONException {\n"
        "        if (!map.containsKey(k)) throw new JSONException(\"missing key\");\n"
        "        return map.get(k);\n"
        "    }\n"
        "    public String getString(String k) throws JSONException { return String.valueOf(get(k)); }\n"
        "    public String optString(String k) { return optString(k, \"\"); }\n"
        "    public String optString(String k, String d) {\n"
        "        Object v = map.get(k);\n"
        "        return v == null ? d : String.valueOf(v);\n"
        "    }\n"
        "    public long getLong(String k) throws JSONException { return ((Number) get(k)).longValue(); }\n"
        "    public long optLong(String k, long d) {\n"
        "        Object v = map.get(k);\n"
        "        return (v instanceof Number) ? ((Number) v).longValue() : d;\n"
        "    }\n"
        "    public int optInt(String k, int d) { return (int) optLong(k, d); }\n"
        "    public boolean optBoolean(String k, boolean d) {\n"
        "        Object v = map.get(k);\n"
        "        return (v instanceof Boolean) ? (Boolean) v : d;\n"
        "    }\n"
        "    public JSONArray optJSONArray(String k) {\n"
        "        Object v = map.get(k);\n"
        "        return (v instanceof JSONArray) ? (JSONArray) v : null;\n"
        "    }\n"
        "    public JSONArray getJSONArray(String k) throws JSONException {\n"
        "        JSONArray a = optJSONArray(k);\n"
        "        if (a == null) throw new JSONException(\"not JSONArray\");\n"
        "        return a;\n"
        "    }\n"
        "    public JSONObject optJSONObject(String k) {\n"
        "        Object v = map.get(k);\n"
        "        return (v instanceof JSONObject) ? (JSONObject) v : null;\n"
        "    }\n"
        "    public JSONObject put(String k, Object v) throws JSONException { map.put(k, v); return this; }\n"
        "    public JSONObject put(String k, boolean v) throws JSONException { map.put(k, v); return this; }\n"
        "    public JSONObject put(String k, int v) throws JSONException { map.put(k, v); return this; }\n"
        "    public JSONObject put(String k, long v) throws JSONException { map.put(k, v); return this; }\n"
        "}\n"
    ),
    "org/automatest/chaoscontrol/ChaosRelayService.java": (
        "package org.automatest.chaoscontrol;\n"
        "import android.content.Context;\n"
        "public final class ChaosRelayService {\n"
        "    static final String ACTION_START = \"org.automatest.chaoscontrol.START_RELAY\";\n"
        "    static final String ACTION_RETRY_NOW = \"org.automatest.chaoscontrol.RETRY_NOW\";\n"
        "    static void notifyPostUpdateRecovery(Context context, String action) {}\n"
        "}\n"
    ),
}

EXTRA_STUBBED_SOURCES: tuple[str, ...] = (
    "ChaosConfigStore.java",
    "ChaosEnvelopeVerifier.java",
    "PackageReplacedReceiver.java",
)
_ACTION_START_RE = re.compile(
    r'^\s*(?:public\s+)?static\s+final\s+String\s+ACTION_START\s*=\s*"org\.automatest\.chaoscontrol\.START_RELAY"\s*;',
    re.M,
)


def check_android_stubs_compile(repo_root: Path) -> tuple[bool, list[str], str]:
    javac = shutil.which("javac")
    if not javac:
        return False, [], "javac not found on PATH"
    pkg_dir = repo_root / "android-app/src/main/java/org/automatest/chaoscontrol"
    if not pkg_dir.is_dir():
        return False, [], f"Missing Java source directory: {pkg_dir}"

    svc_path = pkg_dir / "ChaosRelayService.java"
    if not svc_path.is_file():
        return False, [], "Missing ChaosRelayService.java for ACTION_START stub parity check"
    if not _ACTION_START_RE.search(svc_path.read_text(encoding="utf-8")):
        return False, [], "ChaosRelayService.java ACTION_START visibility or value drifted from stub"

    java_root = repo_root / "android-app/src/main/java"
    pure_jdk = sorted(
        p for p in java_root.rglob("*.java")
        if not ANDROID_IMPORT_RE.search(p.read_text(encoding="utf-8"))
    )
    stubbed = [pkg_dir / name for name in EXTRA_STUBBED_SOURCES]
    missing = [str(p.relative_to(repo_root)) for p in stubbed if not p.is_file()]
    if missing:
        return False, [], f"Missing expected Android Java sources: {missing}"

    sources = sorted(set(pure_jdk + stubbed))
    with tempfile.TemporaryDirectory(prefix="cc-android-stubs-") as td:
        tmp = Path(td)
        stubs_dir = tmp / "stubs"
        out_dir = tmp / "classes"
        out_dir.mkdir()
        stub_paths: list[Path] = []
        for rel, content in STUB_FILES.items():
            fp = stubs_dir / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(content, encoding="utf-8")
            stub_paths.append(fp)

        cmd = [
            javac,
            "--release",
            "17",
            "-encoding",
            "UTF-8",
            "-Xlint:-options",
            "-d",
            str(out_dir),
            *(str(p) for p in stub_paths),
            *(str(p) for p in sources),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=60)
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout).strip()
            return False, [p.name for p in sources], detail
    return True, [p.name for p in sources], ""


def main() -> int:
    repo_root = Path(__file__).resolve().parents[2]
    ok, names, detail = check_android_stubs_compile(repo_root)
    if not ok:
        print(f"FAIL: Android stub compile check failed:\n{detail}", file=sys.stderr)
        return 1
    print(f"OK: Android stub compile check passed ({len(names)} sources, --release 17)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
