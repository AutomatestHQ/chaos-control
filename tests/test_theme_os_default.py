#!/usr/bin/env python3
"""
test_theme_os_default.py - OS-default 3-state Dark/Light theme tests (#215).

Covers:
1. ChaosConfigStore pure-Java default ("system"), normalization, persistence, and
   frozen ChaosControl-SealedDefaults-v3.1.1 hash domain invariant.
2. ThemePalette pure-Java resolution, 3-state cycling, accessibility labels,
   Caliber v2.0 tokens (0% #005596), and WCAG 2.2 AA contrast ratios.
3. AndroidManifest.xml (uiMode configChanges), values/styles.xml (Light default),
   values-night/styles.xml (Dark override), and MainActivity.java live reactivity.
4. desktop-agent/guide_hud.py OS dark/light theme detection, headless fallback,
   WCAG AA contrast, and live Tkinter overlay pill re-theming.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
import types
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests._jdk_cache import compile_cached_java  # noqa: E402
from tests.test_v3_1_device_management import _extract_java_method_body  # noqa: E402

ANDROID_DIR = REPO_ROOT / "android-app" / "src" / "main"
JAVA_DIR = ANDROID_DIR / "java" / "org" / "automatest" / "chaoscontrol"
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def _load_guide_hud():
    spec = importlib.util.spec_from_file_location("guide_hud_theme_test", REPO_ROOT / "desktop-agent" / "guide_hud.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _rel_luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    rgb = [int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def _contrast_ratio(fg: str, bg: str) -> float:
    l1, l2 = sorted((_rel_luminance(fg), _rel_luminance(bg)), reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


def _argb_to_hex(val: int) -> str:
    return f"#{val & 0xFFFFFF:06X}"


def _write_android_stubs(stubs_dir: Path) -> None:
    content_dir = stubs_dir / "android" / "content"
    json_dir = stubs_dir / "org" / "json"
    pkg_dir = stubs_dir / "org" / "automatest" / "chaoscontrol"
    for d in (content_dir, json_dir, pkg_dir):
        d.mkdir(parents=True, exist_ok=True)

    (content_dir / "Context.java").write_text(
        """package android.content;
public class Context {
    public static final int MODE_PRIVATE = 0;
    public Context getApplicationContext() { return this; }
    public SharedPreferences getSharedPreferences(String name, int mode) { return null; }
}
""",
        encoding="utf-8",
    )
    (content_dir / "SharedPreferences.java").write_text(
        """package android.content;
import java.util.Set;
public interface SharedPreferences {
    String getString(String key, String defValue);
    boolean getBoolean(String key, boolean defValue);
    Editor edit();
    interface Editor {
        Editor putString(String key, String value);
        Editor putBoolean(String key, boolean value);
        void apply();
    }
}
""",
        encoding="utf-8",
    )
    (json_dir / "JSONObject.java").write_text(
        """package org.json;
public class JSONObject {
    public JSONObject(String s) {}
    public boolean has(String k) { return false; }
    public String optString(String k, String d) { return d; }
    public boolean optBoolean(String k, boolean d) { return d; }
}
""",
        encoding="utf-8",
    )
    (pkg_dir / "SealedConfig.java").write_text(
        """package org.automatest.chaoscontrol;
final class SealedConfig {
    static final boolean SEALED_MODE = false;
    static final String OWNER_ECDSA_SPKI_B64 = "";
    static final String DEVICE_NICKNAME = "phone";
    static String toLowerHex(byte[] b) { return ""; }
}
""",
        encoding="utf-8",
    )
    (pkg_dir / "SealedPairingDefaults.java").write_text(
        """package org.automatest.chaoscontrol;
final class SealedPairingDefaults {
    static final String DEFAULT_RELAY_WS_URL = "";
    static final String DEFAULT_RELAY_SECRET_HEX = "";
    static final String DEFAULT_E2EE_MASTER_KEY_HEX = "";
    static final String DEFAULT_DEVICE_NICKNAME = "phone";
    static final String DEFAULT_DEVICE_SPKI_SHA256 = "";
}
""",
        encoding="utf-8",
    )


class ThemeOsDefaultTests(unittest.TestCase):
    def test_java_config_store_and_theme_palette_behavior(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            stubs_dir = td_p / "stubs"
            _write_android_stubs(stubs_dir)
            harness_path = td_p / "ThemeHarness.java"
            harness_path.write_text(
                """package org.automatest.chaoscontrol;

import android.content.SharedPreferences;
import java.util.HashMap;
import java.util.Map;

public final class ThemeHarness {
    private static final class MemPrefs implements SharedPreferences {
        final Map<String, Object> data = new HashMap<>();
        @Override public String getString(String k, String d) {
            Object v = data.get(k);
            return v instanceof String ? (String) v : d;
        }
        @Override public boolean getBoolean(String k, boolean d) {
            Object v = data.get(k);
            return v instanceof Boolean ? (Boolean) v : d;
        }
        @Override public Editor edit() {
            final Map<String, Object> staged = new HashMap<>();
            return new Editor() {
                @Override public Editor putString(String k, String v) {
                    staged.put(k, v);
                    return this;
                }
                @Override public Editor putBoolean(String k, boolean v) {
                    staged.put(k, v);
                    return this;
                }
                @Override public void apply() {
                    synchronized (data) {
                        data.putAll(staged);
                        data.notifyAll();
                    }
                }
            };
        }
    }

    private static void awaitPref(MemPrefs prefs, String key, String expected) throws Exception {
        long deadline = System.currentTimeMillis() + 3000L;
        synchronized (prefs.data) {
            while (!expected.equals(prefs.data.get(key)) && System.currentTimeMillis() < deadline) {
                prefs.data.wait(50L);
            }
        }
        if (!expected.equals(prefs.data.get(key))) {
            throw new AssertionError("Expected pref " + key + "=" + expected + " got " + prefs.data.get(key));
        }
    }

    private static void eq(Object actual, Object expected, String label) {
        if (!String.valueOf(expected).equals(String.valueOf(actual))) {
            throw new AssertionError(label + ": expected=" + expected + " actual=" + actual);
        }
    }

    public static void main(String[] args) throws Exception {
        MemPrefs fresh = new MemPrefs();
        ChaosConfigStore cfg = new ChaosConfigStore(fresh);
        eq(cfg.themeMode(), "system", "default themeMode");

        cfg.setThemeMode("  LIGHT ");
        eq(cfg.themeMode(), "light", "setThemeMode light");
        awaitPref(fresh, "theme_mode", "light");

        cfg.setThemeMode("Dark");
        eq(cfg.themeMode(), "dark", "setThemeMode dark");
        awaitPref(fresh, "theme_mode", "dark");

        cfg.setThemeMode("unknown-mode");
        eq(cfg.themeMode(), "system", "invalid mode falls back to system");
        awaitPref(fresh, "theme_mode", "system");

        cfg.setThemeMode(null);
        eq(cfg.themeMode(), "system", "null mode falls back to system");
        awaitPref(fresh, "theme_mode", "system");

        cfg.setThemeMode("   ");
        eq(cfg.themeMode(), "system", "blank mode falls back to system");
        awaitPref(fresh, "theme_mode", "system");

        MemPrefs legacyLight = new MemPrefs();
        legacyLight.data.put("theme_mode", "LIGHT");
        eq(new ChaosConfigStore(legacyLight).themeMode(), "light", "preserved light pref");

        MemPrefs legacyDark = new MemPrefs();
        legacyDark.data.put("theme_mode", " Dark ");
        eq(new ChaosConfigStore(legacyDark).themeMode(), "dark", "preserved dark pref");

        MemPrefs legacyNull = new MemPrefs();
        legacyNull.data.put("theme_mode", null);
        eq(new ChaosConfigStore(legacyNull).themeMode(), "system", "null pref normalizes to system");

        MemPrefs legacyBad = new MemPrefs();
        legacyBad.data.put("theme_mode", "sepia");
        eq(new ChaosConfigStore(legacyBad).themeMode(), "system", "corrupt pref normalizes to system");

        // Rapid concurrent setter toggles must persist in the same total order as in-memory state.
        MemPrefs racePrefs = new MemPrefs();
        ChaosConfigStore raceCfg = new ChaosConfigStore(racePrefs);
        String[] modes = { "light", "dark", "system" };
        java.util.List<String> pkgA = java.util.Arrays.asList("com.example.alpha", "com.example.beta");
        java.util.List<String> pkgB = java.util.Collections.singletonList("com.example.gamma");
        Thread t1 = new Thread(() -> {
            for (int i = 0; i < 60; i++) {
                raceCfg.setThemeMode(modes[i % 3]);
                raceCfg.setPaused((i & 1) == 0);
                raceCfg.setNotificationsEnabled((i & 1) == 1);
                raceCfg.setBlockedPackages((i & 1) == 0 ? pkgA : pkgB);
                raceCfg.updateConnection("wss://relay.example/" + i, "0123456789abcdef0123456789abcdef", (i & 1) == 0);
            }
        });
        Thread t2 = new Thread(() -> {
            for (int i = 0; i < 60; i++) {
                raceCfg.setThemeMode(modes[(i + 1) % 3]);
                raceCfg.setDeviceNickname("nick" + (i % 5));
                raceCfg.updateV3DeviceIdentity("dev" + (i % 4), "spki" + i);
                raceCfg.updateConnection("wss://relay.example/b/" + i, "fedcba9876543210fedcba9876543210", "k" + i, (i & 1) == 1);
            }
        });
        t1.start();
        t2.start();
        t1.join();
        t2.join();
        // Flush single-thread FIFO executor using a strictly unique sentinel never produced by workers.
        String flushSentinel = "flush-sentinel-unique-99999";
        raceCfg.updateV3DeviceIdentity("flush", flushSentinel);
        awaitPref(racePrefs, "device_spki_sha256", flushSentinel);
        eq(racePrefs.data.get("theme_mode"), raceCfg.themeMode(), "persisted themeMode matches memory");
        eq(racePrefs.data.get("owner_paused"), raceCfg.isPaused(), "persisted paused matches memory");
        eq(racePrefs.data.get("notifications_enabled"), raceCfg.notificationsEnabled(), "persisted notifications matches memory");
        eq(racePrefs.data.get("blocked_packages_csv"), String.join(",", raceCfg.blockedPackages()), "persisted blockedPackages matches memory");
        eq(racePrefs.data.get("ws_url"), raceCfg.wsUrl(), "persisted wsUrl matches memory");
        eq(racePrefs.data.get("e2ee_key_hex"), raceCfg.e2eeKeyHex(), "persisted e2eeKeyHex matches memory");
        eq(racePrefs.data.get("device_nickname"), raceCfg.deviceNickname(), "persisted nickname matches memory");
        eq(racePrefs.data.get("device_spki_sha256"), raceCfg.deviceSpkiSha256(), "persisted spki matches memory");

        eq(ThemePalette.normalizeMode(""), "system", "normalize empty");
        eq(ThemePalette.normalizeMode("   "), "system", "normalize blank");
        eq(ThemePalette.normalizeMode("  DARK "), "dark", "normalize dark");
        eq(ThemePalette.normalizeMode("invalid"), "system", "normalize invalid");

        eq(ThemePalette.nextMode("system"), "light", "cycle system->light");
        eq(ThemePalette.nextMode("light"), "dark", "cycle light->dark");
        eq(ThemePalette.nextMode("dark"), "system", "cycle dark->system");
        eq(ThemePalette.nextMode(null), "light", "cycle null->light");

        eq(ThemePalette.modeLabel("system"), "Theme: System", "label system");
        eq(ThemePalette.modeLabel("light"), "Theme: Light", "label light");
        eq(ThemePalette.modeLabel("dark"), "Theme: Dark", "label dark");
        eq(ThemePalette.modeDisplayName("system"), "System Default", "display system");
        eq(ThemePalette.modeAccessibilityDescription("system"),
                "Theme mode. Tap to switch to Light.", "a11y system");
        eq(ThemePalette.modeAccessibilityDescription("light"),
                "Theme mode. Tap to switch to Dark.", "a11y light");
        eq(ThemePalette.modeAccessibilityDescription("dark"),
                "Theme mode. Tap to switch to System Default.", "a11y dark");

        eq(ThemePalette.resolve("system", false).dark, false, "resolve system light");
        eq(ThemePalette.resolve("system", true).dark, true, "resolve system dark");
        eq(ThemePalette.resolve("light", true).dark, false, "resolve light overrides night");
        eq(ThemePalette.resolve("dark", false).dark, true, "resolve dark overrides day");

        ThemePalette d = ThemePalette.dark();
        ThemePalette l = ThemePalette.light();
        System.out.println("DARK=" + d.bgPage + "," + d.bgCard + "," + d.bgInput + "," + d.bgConsole + ","
                + d.border + "," + d.textPrimary + "," + d.textSecondary + "," + d.accentPrimary + ","
                + d.accentOnPrimary + "," + d.pillOkBg + "," + d.pillOkFg + "," + d.pillWarnBg + ","
                + d.pillWarnFg + "," + d.pillErrBg + "," + d.pillErrFg + "," + d.consoleFg + ","
                + d.switchThumbChecked + "," + d.switchThumbUnchecked + ","
                + d.switchTrackChecked + "," + d.switchTrackUnchecked + "," + d.hudPillFg);
        System.out.println("LIGHT=" + l.bgPage + "," + l.bgCard + "," + l.bgInput + "," + l.bgConsole + ","
                + l.border + "," + l.textPrimary + "," + l.textSecondary + "," + l.accentPrimary + ","
                + l.accentOnPrimary + "," + l.pillOkBg + "," + l.pillOkFg + "," + l.pillWarnBg + ","
                + l.pillWarnFg + "," + l.pillErrBg + "," + l.pillErrFg + "," + l.consoleFg + ","
                + l.switchThumbChecked + "," + l.switchThumbUnchecked + ","
                + l.switchTrackChecked + "," + l.switchTrackUnchecked + "," + l.hudPillFg);
        System.exit(0);
    }
}
""",
                encoding="utf-8",
            )
            sources = [
                *(str(p) for p in stubs_dir.rglob("*.java")),
                str(JAVA_DIR / "ChaosConfigStore.java"),
                str(JAVA_DIR / "ThemePalette.java"),
                str(harness_path),
            ]
            classes_dir = compile_cached_java(sources, extra_args=("-encoding", "UTF-8"))
            proc = subprocess.run(
                ["java", "-cp", str(classes_dir), "org.automatest.chaoscontrol.ThemeHarness"],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")

            parsed: dict[str, list[str]] = {}
            for line in proc.stdout.strip().splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    parsed[k] = [_argb_to_hex(int(x)) for x in v.split(",")]
            for name in ("DARK", "LIGHT"):
                bg_page, bg_card, bg_input, bg_console, border, text_p, text_s, accent, on_accent, ok_bg, ok_fg, warn_bg, warn_fg, err_bg, err_fg, console_fg, sw_th_on, sw_th_off, sw_tr_on, sw_tr_off, hud_fg = parsed[name]
                for pair_name, fg, bg in (
                    (f"{name}.textPrimary/bgPage", text_p, bg_page),
                    (f"{name}.textPrimary/bgCard", text_p, bg_card),
                    (f"{name}.textSecondary/bgPage", text_s, bg_page),
                    (f"{name}.textSecondary/bgCard", text_s, bg_card),
                    (f"{name}.textPrimary/bgInput", text_p, bg_input),
                    (f"{name}.console", console_fg, bg_console),
                    (f"{name}.accentOnPrimary/accent", on_accent, accent),
                    (f"{name}.pillOk", ok_fg, ok_bg),
                    (f"{name}.pillWarn", warn_fg, warn_bg),
                    (f"{name}.pillErr", err_fg, err_bg),
                ):
                    self.assertGreaterEqual(_contrast_ratio(fg, bg), 4.5, f"Low WCAG contrast for {pair_name}: {fg} on {bg}")
                # WCAG 2.2 SC 1.4.11 non-text contrast >= 3.0:1 across borders and checked/unchecked Switch thumb/track states.
                for b_name, fg, bg in (
                    (f"{name}.border/bgPage", border, bg_page),
                    (f"{name}.border/bgCard", border, bg_card),
                    (f"{name}.border/bgInput", border, bg_input),
                    (f"{name}.border/bgConsole", border, bg_console),
                    (f"{name}.switchThumbChecked/TrackChecked", sw_th_on, sw_tr_on),
                    (f"{name}.switchTrackChecked/bgCard", sw_tr_on, bg_card),
                    (f"{name}.switchTrackChecked/bgPage", sw_tr_on, bg_page),
                    (f"{name}.switchThumbUnchecked/TrackUnchecked", sw_th_off, sw_tr_off),
                    (f"{name}.switchTrackUnchecked/bgCard", sw_tr_off, bg_card),
                    (f"{name}.switchTrackUnchecked/bgPage", sw_tr_off, bg_page),
                    (f"{name}.accentPrimary/bgPage", accent, bg_page),
                    (f"{name}.accentPrimary/bgCard", accent, bg_card),
                    *(
                        (
                            (f"{name}.switchThumbChecked/bgCard", sw_th_on, bg_card),
                            (f"{name}.switchThumbUnchecked/bgCard", sw_th_off, bg_card),
                        )
                        if name == "DARK"
                        else ()
                    ),
                ):
                    self.assertGreaterEqual(_contrast_ratio(fg, bg), 3.0, f"Low WCAG SC 1.4.11 contrast for {b_name}: {fg} on {bg}")
                self.assertNotIn("#005596", parsed[name])
                self.assertNotIn("#F2F7FC", parsed[name])
            # Cross-app Caliber v2.0 P0 tokens (#334).
            self.assertEqual(parsed["DARK"][7], "#E11D48")
            self.assertEqual((parsed["DARK"][9], parsed["DARK"][11], parsed["DARK"][13]), ("#162033", "#162033", "#162033"))
            self.assertEqual((parsed["LIGHT"][0], parsed["LIGHT"][1], parsed["LIGHT"][3]), ("#FFFFFF", "#F8FAFC", "#FFFFFF"))
            self.assertEqual((parsed["LIGHT"][4], parsed["LIGHT"][5], parsed["LIGHT"][20]), ("#526378", "#0F172A", "#0F172A"))

    def test_android_manifest_styles_and_main_activity_contracts(self) -> None:
        manifest = ET.parse(ANDROID_DIR / "AndroidManifest.xml").getroot()
        act = manifest.find("./application/activity[@android:name='.MainActivity']", {"android": "http://schemas.android.com/apk/res/android"})
        self.assertIsNotNone(act)
        assert act is not None
        cfg_changes = set(act.attrib.get(f"{ANDROID_NS}configChanges", "").split("|"))
        self.assertIn("uiMode", cfg_changes)

        def _parse_style(path: Path) -> tuple[str, dict[str, str]]:
            root = ET.parse(path).getroot()
            style_el = root.find("./style[@name='ChaosControlTheme']")
            self.assertIsNotNone(style_el)
            assert style_el is not None
            items = {el.attrib["name"]: (el.text or "").strip() for el in style_el.findall("./item")}
            return style_el.attrib.get("parent", ""), items

        light_parent, light_items = _parse_style(ANDROID_DIR / "res" / "values" / "styles.xml")
        night_parent, night_items = _parse_style(ANDROID_DIR / "res" / "values-night" / "styles.xml")
        self.assertEqual(light_parent, "@android:style/Theme.DeviceDefault.Light.NoActionBar")
        self.assertEqual(light_items["android:windowBackground"], "#FFFFFF")
        self.assertEqual(light_items["android:statusBarColor"], "#FFFFFF")
        self.assertEqual(light_items["android:navigationBarColor"], "#FFFFFF")
        self.assertEqual(light_items["android:windowLightStatusBar"], "true")
        self.assertEqual(light_items["android:windowLightNavigationBar"], "true")
        self.assertEqual(light_items["android:textColorPrimary"], "#0F172A")
        self.assertEqual(night_parent, "@android:style/Theme.DeviceDefault.NoActionBar")
        self.assertEqual(night_items["android:windowBackground"], "#0F172A")
        self.assertEqual(night_items["android:statusBarColor"], "#0F172A")
        self.assertEqual(night_items["android:navigationBarColor"], "#0F172A")
        self.assertEqual(night_items["android:windowLightStatusBar"], "false")
        self.assertEqual(night_items["android:windowLightNavigationBar"], "false")

        cfg_src = (JAVA_DIR / "ChaosConfigStore.java").read_text(encoding="utf-8")
        self.assertIn('"ChaosControl-SealedDefaults-v3.1.1|"', cfg_src)
        self.assertIn('prefs.getString("theme_mode", THEME_SYSTEM)', cfg_src)

        main_src = (JAVA_DIR / "MainActivity.java").read_text(encoding="utf-8")
        for token in (
            "onConfigurationChanged(Configuration newConfig)",
            "Configuration.UI_MODE_NIGHT_MASK",
            "Configuration.UI_MODE_NIGHT_YES",
            "ThemePalette.nextMode(",
            "ThemePalette.resolve(",
            "setStateDescription(",
            "setContentDescription(",
            "ContextThemeWrapper",
            "Theme_DeviceDefault_Dialog_Alert",
            "Theme_DeviceDefault_Light_Dialog_Alert",
            "newThemedDialogBuilder(",
            "setCustomTitle(",
            "InsetDrawable",
            "RippleDrawable",
            "ColorStateList",
            "styleSwitch(",
            "setTrackDrawable(",
            "setTrackTintMode(",
            "setTrackTintList(",
            "setThumbDrawable(",
            "setThumbTintMode(",
            "setThumbTintList(",
            "setShowText(false)",
            "android.R.attr.state_enabled",
            "android.R.attr.state_checked",
        ):
            self.assertIn(token, main_src)

        # Verify applyThemeInPlace() styles all 4 Switch widgets and refreshes the Advanced ripple across Light/Dark/System switches.
        apply_body = _extract_java_method_body(main_src, "private void applyThemeInPlace()")
        for sw_name in (
            "allowMainSwitch",
            "keepScreenAwakeSwitch",
            "wakeScreenForSessionSwitch",
            "pauseSwitch",
        ):
            self.assertIn(f"if ({sw_name} != null) styleSwitch({sw_name}, p);", apply_body)
        self.assertIn("new RippleDrawable(", apply_body)
        self.assertIn("withAlpha(p.textPrimary, p.dark ? 0x33 : 0x1F)", apply_body)
        # Verify styleSwitch() replaces framework translucent drawables with opaque pill track + inset oval thumb.
        switch_body = _extract_java_method_body(main_src, "private void styleSwitch(Switch sw, ThemePalette p)")
        for req_sw_tok in (
            "GradientDrawable.RECTANGLE",
            "GradientDrawable.OVAL",
            "PorterDuff.Mode.SRC_IN",
            "new InsetDrawable(thumbCore, dp(3))",
            "padding.setEmpty();",
            "-android.R.attr.state_enabled",
            "android.R.attr.state_checked",
        ):
            self.assertIn(req_sw_tok, switch_body)
        # Confirm applyThemeInPlace() is invoked on initial create, theme toggle, onResume night flip, and onConfigurationChanged.
        self.assertGreaterEqual(main_src.count("applyThemeInPlace();"), 4)
        self.assertNotIn("selectableItemBackground", main_src)

        for path in (
            JAVA_DIR / "ChaosConfigStore.java",
            JAVA_DIR / "ThemePalette.java",
            JAVA_DIR / "MainActivity.java",
            ANDROID_DIR / "res" / "values" / "styles.xml",
            ANDROID_DIR / "res" / "values-night" / "styles.xml",
            REPO_ROOT / "desktop-agent" / "guide_hud.py",
        ):
            txt = path.read_text(encoding="utf-8").upper()
            self.assertNotIn("005596", txt, f"Forbidden Sapphire #005596 found in {path}")
            self.assertNotIn("111827", txt, f"Legacy dark #111827 found in {path}")
            self.assertNotIn("0B1220", txt, f"Legacy dark #0B1220 found in {path}")

    def test_guide_hud_os_theme_detection_palette_and_live_tk_retheme(self) -> None:
        gh = _load_guide_hud()

        dark_pal = gh.resolve_hud_palette("dark")
        light_pal = gh.resolve_hud_palette("light")
        self.assertEqual(dark_pal["pill_bg"], "#0F172A")
        self.assertEqual(light_pal["pill_bg"], "#FFFFFF")
        self.assertEqual(light_pal["pill_fg"], "#181D27")
        self.assertGreaterEqual(_contrast_ratio(dark_pal["pill_fg"], dark_pal["pill_bg"]), 4.5)
        self.assertGreaterEqual(_contrast_ratio(light_pal["pill_fg"], light_pal["pill_bg"]), 4.5)
        self.assertEqual(gh.resolve_hud_palette("system", os_theme="light")["theme"], "light")
        self.assertEqual(gh.resolve_hud_palette("system", os_theme=" LIGHT ")["theme"], "light")
        self.assertEqual(gh.resolve_hud_palette("system", os_theme="Dark")["theme"], "dark")
        self.assertEqual(gh.resolve_hud_palette("light", os_theme="dark")["theme"], "light")
        self.assertEqual(gh.resolve_hud_palette("dark", os_theme="light")["theme"], "dark")
        self.assertEqual(gh.resolve_hud_palette("invalid", os_theme="dark")["theme_mode"], "system")
        custom_border = gh.resolve_hud_palette("dark", border_color="#1E293B")
        self.assertEqual(custom_border["pill_fg"], "#F59E0B")
        self.assertGreaterEqual(_contrast_ratio(custom_border["pill_fg"], custom_border["pill_bg"]), 4.5)
        blank_border = gh.resolve_hud_palette("dark", border_color="   ")
        self.assertEqual(blank_border["border_color"], gh.CONSENT_BORDER_COLOR)

        # Linux gsettings detection + GTK_THEME + COLORFGBG + headless fallback
        with mock.patch.object(gh.sys, "platform", "linux"), mock.patch.object(
            gh, "_has_display", return_value=True
        ), mock.patch.object(gh.shutil, "which", return_value="/usr/bin/gsettings"):
            with mock.patch.object(
                gh.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["gsettings"], 0, "'prefer-light'\n", ""),
            ):
                self.assertEqual(gh.detect_os_theme(), "light")
            with mock.patch.object(
                gh.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["gsettings"], 0, "'prefer-dark'\n", ""),
            ):
                self.assertEqual(gh.detect_os_theme(), "dark")
            with mock.patch.object(
                gh.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["gsettings"], 0, "'default'\n", ""),
            ), mock.patch.dict(os.environ, {"GTK_THEME": "Adwaita:dark", "COLORFGBG": ""}, clear=False):
                self.assertEqual(gh.detect_os_theme(), "dark")
            with mock.patch.object(
                gh.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["gsettings"], 0, "'default'\n", ""),
            ), mock.patch.dict(os.environ, {"GTK_THEME": "", "COLORFGBG": ""}, clear=False):
                self.assertEqual(gh.detect_os_theme(), "light")
            with mock.patch.object(
                gh.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(["gsettings"], 0.5),
            ), mock.patch.dict(os.environ, {"GTK_THEME": "Arc-Darker", "COLORFGBG": ""}, clear=False):
                self.assertEqual(gh.detect_os_theme(), "light")

        with mock.patch.object(gh.sys, "platform", "linux"), mock.patch.object(
            gh, "_has_display", return_value=False
        ), mock.patch.dict(os.environ, {"GTK_THEME": "Adwaita:dark", "COLORFGBG": ""}, clear=False):
            self.assertEqual(gh.detect_os_theme(), "dark")

        with mock.patch.object(gh.sys, "platform", "linux"), mock.patch.object(
            gh, "_has_display", return_value=False
        ), mock.patch.dict(os.environ, {"GTK_THEME": "", "COLORFGBG": "0;15"}, clear=False):
            self.assertEqual(gh.detect_os_theme(), "light")

        with mock.patch.object(gh.sys, "platform", "linux"), mock.patch.object(
            gh, "_has_display", return_value=False
        ), mock.patch.dict(os.environ, {"GTK_THEME": "", "COLORFGBG": "abc;xyz"}, clear=False):
            self.assertEqual(gh.detect_os_theme(), "dark")

        with mock.patch.object(gh.sys, "platform", "linux"), mock.patch.object(
            gh, "_has_display", return_value=False
        ), mock.patch.dict(os.environ, {"GTK_THEME": "", "COLORFGBG": ""}, clear=False):
            self.assertEqual(gh.detect_os_theme(), "dark")

        # macOS defaults detection (missing key -> light, unrelated rc=1 -> fallback)
        with mock.patch.object(gh.sys, "platform", "darwin"):
            with mock.patch.object(
                gh.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["defaults"], 0, "Dark\n", ""),
            ):
                self.assertEqual(gh.detect_os_theme(), "dark")
            with mock.patch.object(
                gh.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["defaults"], 1, "", "does not exist"),
            ):
                self.assertEqual(gh.detect_os_theme(), "light")
            with mock.patch.object(
                gh.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["defaults"], 1, "", "permission denied"),
            ), mock.patch.dict(os.environ, {"COLORFGBG": "0;15"}, clear=False):
                self.assertEqual(gh.detect_os_theme(), "light")

        # Windows winreg detection
        class _FakeKey:
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

        fake_winreg = types.SimpleNamespace(
            HKEY_CURRENT_USER=1,
            OpenKey=lambda *_a: _FakeKey(),
            QueryValueEx=lambda *_a: (1, 4),
        )
        with mock.patch.object(gh.sys, "platform", "win32"), mock.patch.dict(sys.modules, {"winreg": fake_winreg}):
            self.assertEqual(gh.detect_os_theme(), "light")

        # Headless annotate defaults to system theme mode
        hud_headless = gh.GuideHudController(enable_tk=False)
        self.assertEqual(hud_headless.theme_mode, "system")
        with mock.patch.object(gh, "detect_os_theme", return_value="light"):
            rep = hud_headless.annotate(label="Check")
        self.assertTrue(rep["headless"])
        self.assertEqual(rep["theme_mode"], "system")
        self.assertEqual(rep["resolved_theme"], "light")

        # Explicit theme_mode override ignores OS theme
        hud_light = gh.GuideHudController(enable_tk=False, theme_mode="light")
        with mock.patch.object(gh, "detect_os_theme", return_value="dark"):
            rep_light = hud_light.annotate(label="Forced light")
        self.assertEqual(rep_light["theme_mode"], "light")
        self.assertEqual(rep_light["resolved_theme"], "light")

        # Live fake Tkinter overlay updates pill colors when OS theme flips dark -> light
        created_roots = []
        created_pills = []
        pill_snapshots = []

        class _FakeWidget:
            def __init__(self, *args, **kwargs):
                self.cfg = dict(kwargs)
                self.destroyed = False

            def configure(self, **kwargs):
                self.cfg.update(kwargs)

            def pack(self, **_kw):
                pass

            def title(self, _t):
                pass

            def overrideredirect(self, _b):
                pass

            def attributes(self, *_a):
                pass

            def bind(self, *_a):
                pass

            def geometry(self, _g):
                pass

            def update_idletasks(self):
                if created_pills:
                    pill_snapshots.append(dict(created_pills[0].cfg))

            def destroy(self):
                self.destroyed = True

        def _fake_tk():
            w = _FakeWidget()
            created_roots.append(w)
            return w

        def _fake_label(*args, **kwargs):
            w = _FakeWidget(*args, **kwargs)
            created_pills.append(w)
            return w

        fake_tk_mod = types.SimpleNamespace(Tk=_fake_tk, Label=_fake_label)
        hud_tk = gh.GuideHudController(enable_tk=True)
        with mock.patch.dict(sys.modules, {"tkinter": fake_tk_mod}), mock.patch.object(
            gh, "_has_display", return_value=True
        ):
            with mock.patch.object(gh, "detect_os_theme", return_value="dark"):
                r1 = hud_tk.annotate(label="Dark check")
            with mock.patch.object(gh, "detect_os_theme", return_value="light"):
                r2 = hud_tk.annotate(label="Light check")
            hud_tk.close()

        self.assertTrue(r1["rendered"])
        self.assertEqual(r1["resolved_theme"], "dark")
        self.assertTrue(r2["rendered"])
        self.assertEqual(r2["resolved_theme"], "light")
        self.assertEqual(len(created_roots), 1)
        self.assertEqual(len(created_pills), 1)
        self.assertEqual(len(pill_snapshots), 2)
        self.assertEqual(pill_snapshots[0]["bg"], "#0F172A")
        self.assertEqual(pill_snapshots[0]["fg"], "#F59E0B")
        self.assertEqual(pill_snapshots[1]["bg"], "#FFFFFF")
        self.assertEqual(pill_snapshots[1]["fg"], "#181D27")
        self.assertTrue(created_roots[0].destroyed)


if __name__ == "__main__":
    unittest.main()
