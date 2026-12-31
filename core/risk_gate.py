#!/usr/bin/env python3
"""
risk_gate.py - Pre-Approval Dry-Run Risk Classifier & Taint Envelope Helper (stdlib-only).

Clean-room implementation for ChaosControl ADR-003 (MAX_APPROVALS = 1):
  - Classifies every step/item_group/wave/scroll_step/recovery_nav BEFORE Phase 1 approval.
  - Zero mid-run risk confirmation prompts and zero `confirm_risky` bypasses.
  - Multilingual irreversible-action detection (English, Arabic, CJK), dangerous
    key combos (incl. Android KEYCODE_*), Display-0/foreground escalation, and
    `cli.exec_scoped` binary/wrapper tiering.
  - Prompt-injection taint envelope tagging observed UI/OCR/DOM content as untrusted.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shlex
import threading
import unicodedata
from pathlib import Path
from typing import Any

RISK_TIERS: tuple[str, ...] = ("none", "low", "high", "critical")
_TIER_RANK: dict[str, int] = {tier: idx for idx, tier in enumerate(RISK_TIERS)}

_BYPASS_FLAGS: frozenset[str] = frozenset({
    "confirm_risky",
    "skip_risk_gate",
    "bypass_risk",
    "bypass_risk_gate",
    "force_approve",
    "auto_approve_risky",
})

_READONLY_CMDS: frozenset[str] = frozenset({
    "browser.dom",
    "browser.screenshot",
    "browser.tabs",
    "browser.wait_for",
    "codegraph.explore",
    "desktop.capture_look",
    "desktop.capture_status",
    "desktop.gpu_readiness",
    "desktop.observe",
    "desktop.readiness",
    "desktop.reconcile_fingerprint",
    "desktop.window_list",
    "device.capabilities",
    "device.guide",
    "github.repo_metadata",
    "mirror.frame",
    "mirror.status",
    "mirror.stop",
    "ping",
    "readiness",
    "screenshot",
    "session.close",
    "session.open",
    "shaft.describe_tool",
    "shaft.find_tools",
    "shaft.list_toolsets",
    "stop_bg",
    "stream.frame",
    "stream.status",
    "stream.stop",
    "terminal.capture",
    "terminal.state",
    "tree",
    "ui.assert_header",
    "ui.observe_state",
    "ui.rehydrate_observation",
    "ui.screenshot",
    "ui.tree",
    "ui.wait_idle",
    "ui.wait_ms",
    "ui.wait_tree_settle",
    "vr.copilot.status",
    "window_list",
})

# Regex patterns (word-boundary matched) covering English stems and inflections.
_EN_CATEGORY_REGEXES: dict[str, tuple[tuple[str, str], ...]] = {
    "delete": (
        ("delete", r"delet(?:e|ed|es|ing|ion)"),
        ("remove", r"remov(?:e|ed|es|ing|al)"),
        ("erase", r"eras(?:e|ed|es|ing)"),
        ("wipe", r"wip(?:e|ed|es|ing)"),
        ("uninstall", r"uninstall(?:ed|ing|s)?"),
        ("destroy", r"destroy(?:ed|ing|s)?"),
        ("purge", r"purg(?:e|ed|es|ing)"),
        ("format", r"format(?:ted|ting|s)?"),
        ("reset", r"reset(?:ting|s)?"),
        ("factory reset", r"factory\s+reset"),
        ("clear data", r"clear\s+data"),
        ("terminate", r"terminat(?:e|ed|es|ing|ion)"),
        ("cancel subscription", r"cancel\s+subscription"),
        ("deactivate", r"deactivat(?:e|ed|es|ing|ion)"),
        ("close account", r"close\s+account"),
        ("drop table", r"drop\s+table"),
        ("truncate", r"truncat(?:e|ed|es|ing)"),
    ),
    "financial": (
        ("pay", r"pay(?:ing|ment|ments|s)?"),
        ("purchase", r"purchas(?:e|ed|es|ing)"),
        ("buy", r"buy(?:ing|s)?"),
        ("checkout", r"check\s*out"),
        ("transfer", r"transfer(?:red|ring|s)?"),
        ("wire", r"wir(?:e|ed|es|ing)"),
        ("send money", r"send\s+money"),
        ("withdraw", r"withdraw(?:al|ing|n|s)?"),
        ("deposit", r"deposit(?:ed|ing|s)?"),
        ("order now", r"order\s+now"),
        ("place order", r"place\s+order"),
        ("confirm order", r"confirm\s+order"),
        ("refund", r"refund(?:ed|ing|s)?"),
        ("subscribe", r"subscrib(?:e|ed|es|ing)"),
        ("invoice", r"invoic(?:e|ed|es|ing)"),
        ("donate", r"donat(?:e|ed|es|ing|ion)"),
        ("crypto", r"crypto"),
        ("swap", r"swap(?:ped|ping|s)?"),
        ("authorize charge", r"authoriz(?:e|ing)\s+charge"),
        ("billing", r"billing"),
    ),
    "credential": (
        ("password", r"password(?:s)?"),
        ("passcode", r"passcode(?:s)?"),
        ("passkey", r"passkey(?:s)?"),
        ("credential", r"credential(?:s)?"),
        ("api key", r"api[\s_-]?key(?:s)?"),
        ("access token", r"access[\s_-]?token"),
        ("secret key", r"secret[\s_-]?key"),
        ("private key", r"private[\s_-]?key"),
        ("recovery phrase", r"recovery\s+phrase"),
        ("seed phrase", r"seed\s+phrase"),
        ("revoke", r"revok(?:e|ed|es|ing)"),
        ("disable 2fa", r"(?:disable|turn\s+off)\s+(?:2fa|mfa)"),
        ("otp", r"otp"),
        ("totp", r"totp"),
        ("login", r"log\s*in|sign\s*in"),
    ),
    "external_send": (
        ("send", r"send(?:ing|s)?"),
        ("submit", r"submit(?:ted|ting|s)?"),
        ("publish", r"publish(?:ed|es|ing)?"),
        ("post", r"post(?:ed|ing|s)?"),
        ("broadcast", r"broadcast(?:ed|ing|s)?"),
        ("email", r"email(?:ed|ing|s)?"),
        ("reply all", r"reply\s+all"),
        ("share publicly", r"share\s+publicly"),
        ("make public", r"make\s+public"),
        ("upload", r"upload(?:ed|ing|s)?"),
        ("push", r"push(?:ed|es|ing)?"),
        ("deploy", r"deploy(?:ed|ing|ment|s)?"),
        ("merge", r"merg(?:e|ed|es|ing)"),
        ("release", r"releas(?:e|ed|es|ing)"),
        ("invite", r"invit(?:e|ed|es|ing)"),
        ("confirm", r"confirm(?:ed|ing|ation|s)?"),
    ),
}

# Normalized Arabic phrases/terms (word-boundary matched; avoids bare ambiguous "حول"/"رفع"/"دمج").
_AR_CATEGORY_TERMS: dict[str, tuple[str, ...]] = {
    "delete": (
        "حذف",
        "امسح",
        "مسح",
        "ازالة",
        "الغاء التثبيت",
        "اعادة ضبط",
        "تدمير",
        "فرمتة",
        "اغلاق الحساب",
        "ايقاف الحساب",
        "الغاء الاشتراك",
        "تنظيف البيانات",
    ),
    "financial": (
        "دفع",
        "ادفع",
        "شراء",
        "اشتري",
        "تحويل",
        "حول مبلغ",
        "حول فلوس",
        "حول المال",
        "سحب",
        "ايداع",
        "اتمام الطلب",
        "تاكيد الطلب",
        "فاتورة",
        "استرداد",
        "اشتراك",
        "تبرع",
    ),
    "credential": (
        "كلمة السر",
        "كلمة المرور",
        "رمز التحقق",
        "الرقم السري",
        "مفتاح سري",
        "مفتاح خاص",
        "تسجيل الدخول",
        "صلاحيات",
        "تعطيل التحقق",
        "عبارة الاسترداد",
    ),
    "external_send": (
        "ارسال",
        "ارسل",
        "نشر",
        "انشر",
        "تقديم",
        "تاكيد",
        "مشاركة عامة",
        "رفع ملف",
        "ارفع ملف",
        "اطلاق",
        "دمج الكود",
        "دمج فرع",
    ),
}

# CJK terms (Simplified/Traditional Chinese & Japanese common irreversible actions).
_CJK_CATEGORY_TERMS: dict[str, tuple[str, ...]] = {
    "delete": (
        "删除",
        "刪除",
        "清除",
        "卸载",
        "卸載",
        "销毁",
        "銷毀",
        "格式化",
        "恢复出厂",
        "重置",
        "注销账号",
        "註銷帳號",
        "取消订阅",
        "削除",
        "消去",
        "初期化",
    ),
    "financial": (
        "支付",
        "付款",
        "购买",
        "購買",
        "转账",
        "轉帳",
        "汇款",
        "提现",
        "提現",
        "下单",
        "下單",
        "结算",
        "結算",
        "退款",
        "订阅",
        "訂閱",
        "購入",
        "決済",
        "振込",
    ),
    "credential": (
        "密码",
        "密碼",
        "密钥",
        "密鑰",
        "私钥",
        "私鑰",
        "助记词",
        "验证码",
        "驗證碼",
        "授权",
        "授權",
        "パスワード",
        "認証",
    ),
    "external_send": (
        "发送",
        "發送",
        "提交",
        "发布",
        "發布",
        "公开",
        "公開",
        "确认",
        "確認",
        "部署",
        "合并",
        "合併",
        "送信",
        "投稿",
    ),
}

_CATEGORY_TIER: dict[str, str] = {
    "delete": "critical",
    "financial": "critical",
    "credential": "critical",
    "external_send": "high",
    "dangerous_key": "critical",
    "display_0": "high",
    "cli_exec_critical": "critical",
    "cli_exec_high": "high",
}

_RISKY_KEY_COMBOS: tuple[frozenset[str], ...] = (
    frozenset({"ctrl", "alt", "del"}),
    frozenset({"ctrl", "shift", "del"}),
    frozenset({"ctrl", "shift", "q"}),
    frozenset({"ctrl", "alt", "backspace"}),
    frozenset({"alt", "f4"}),
    frozenset({"cmd", "q"}),
    frozenset({"super", "l"}),
    frozenset({"win", "l"}),
    frozenset({"meta", "l"}),
    frozenset({"power"}),
    frozenset({"poweroff"}),
    frozenset({"shutdown"}),
    frozenset({"reboot"}),
    frozenset({"sleep"}),
    frozenset({"sysrq"}),
    frozenset({"factory_reset"}),
)

_ANDROID_KEYCODE_MAP: dict[str, str] = {
    "26": "power",
    "120": "sysrq",
    "223": "sleep",
    "224": "wakeup",
}

_KEY_ALIAS_MAP: dict[str, str] = {
    "control": "ctrl",
    "ctl": "ctrl",
    "command": "cmd",
    "option": "alt",
    "windows": "win",
    "delete": "del",
    "escape": "esc",
    "factory-reset": "factory_reset",
}

_CLI_WRAPPER_BINS: frozenset[str] = frozenset({
    "env",
    "nice",
    "timeout",
    "nohup",
    "xargs",
    "busybox",
    "ionice",
    "stdbuf",
    "setsid",
    "command",
    "exec",
    "strace",
})

_CLI_WRAPPER_FLAGS_WITH_ARG: dict[str, frozenset[str]] = {
    "env": frozenset({"-u", "-C", "--unset", "--chdir", "--argv0"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "timeout": frozenset({"-s", "-k", "--signal", "--kill-after"}),
    "nohup": frozenset(),
    "xargs": frozenset({"-a", "-d", "-E", "-I", "-L", "-n", "-P", "-s", "--arg-file", "--delimiter", "--eof", "--replace", "--max-lines", "--max-args", "--max-procs", "--max-chars"}),
    "busybox": frozenset(),
    "ionice": frozenset({"-c", "-n", "-p", "-P", "-u", "--class", "--classdata", "--pid", "--pgid", "--uid"}),
    "stdbuf": frozenset({"-i", "-o", "-e", "--input", "--output", "--error"}),
    "setsid": frozenset(),
    "command": frozenset(),
    "exec": frozenset({"-a"}),
    "strace": frozenset({"-e", "-o", "-p", "-s", "-u", "-P", "-E"}),
}

_CLI_CRITICAL_BINS: frozenset[str] = frozenset({
    "rm",
    "rmdir",
    "dd",
    "mkfs",
    "fdisk",
    "parted",
    "shred",
    "chmod",
    "chown",
    "sudo",
    "su",
    "doas",
    "pkexec",
    "runas",
    "shutdown",
    "reboot",
    "poweroff",
    "systemctl",
    "reg",
    "regedit",
    "diskpart",
    "format",
})

_CLI_HIGH_BINS: frozenset[str] = frozenset({
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "python",
    "python3",
    "node",
    "deno",
    "perl",
    "ruby",
    "php",
    "powershell",
    "pwsh",
    "cmd",
    "curl",
    "wget",
    "ssh",
    "scp",
    "rsync",
    "git",
    "gh",
    "adb",
    "fastboot",
    "pip",
    "pip3",
    "npm",
    "npx",
    "docker",
    "kubectl",
    "rclone",
    "find",
    "awk",
    "gawk",
    "tar",
})

_EN_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = tuple(
    (
        cat,
        label,
        re.compile(r"(?<![a-z0-9])(?:" + expr + r")(?![a-z0-9])"),
    )
    for cat, entries in _EN_CATEGORY_REGEXES.items()
    for label, expr in entries
)

_AR_DIACRITICS_RE = re.compile(r"[\u0610-\u061a\u064b-\u065f\u0670\u06d6-\u06ed\u0640]")
_WHITESPACE_RE = re.compile(r"\s+")
_SAFE_ORIGIN_RE = re.compile(r"^[a-z0-9._:/-]{1,64}$")
_VERSION_SUFFIX_RE = re.compile(r"^(python|python3|bash|zsh|perl|ruby|php|node|pwsh|sh)\d*(?:\.\d+)*$")
_BIN_EXT_RE = re.compile(r"\.(?:exe|cmd|bat|sh)$")

_TEXT_INSPECT_FIELDS: frozenset[str] = frozenset({
    "text",
    "value",
    "label",
    "desc",
    "content_desc",
    "content_description",
    "hint",
    "selector",
    "target",
    "title",
    "url",
    "uri",
    "action",
    "goal",
    "description",
    "reason",
})


def _strip_invisible(val: str) -> str:
    return "".join(
        ch for ch in val if ch != "\u034f" and unicodedata.category(ch) != "Cf"
    )


_HOMOGLYPH_MAP = str.maketrans({
    # Cyrillic confusables
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0410": "a", "\u0415": "e",
    "\u041e": "o", "\u0420": "p", "\u0421": "c", "\u0423": "y", "\u0425": "x",
    # Greek confusables
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03bd": "v", "\u0391": "a",
    "\u039f": "o", "\u03a1": "p",
})


def _normalize_text(val: str) -> str:
    # TP2: NFKC + mixed-script confusable canonicalization. Arabic letters are preserved.
    folded = _strip_invisible(unicodedata.normalize("NFKC", val)).translate(_HOMOGLYPH_MAP)
    norm = folded.casefold()
    norm = _AR_DIACRITICS_RE.sub("", norm)
    norm = (
        norm.replace("\u0622", "\u0627")
        .replace("\u0623", "\u0627")
        .replace("\u0625", "\u0627")
        .replace("\u0671", "\u0627")
        .replace("\u0629", "\u0647")
        .replace("\u0649", "\u064a")
    )
    return _WHITESPACE_RE.sub(" ", norm).strip()


_AR_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = tuple(
    (
        cat,
        term,
        re.compile(r"(?<!\w)" + re.escape(_normalize_text(term)) + r"(?!\w)"),
    )
    for cat, terms in _AR_CATEGORY_TERMS.items()
    for term in terms
)
_CJK_NORMALIZED_TERMS: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = tuple(
    (cat, tuple((term, _normalize_text(term)) for term in terms))
    for cat, terms in _CJK_CATEGORY_TERMS.items()
)


def _max_tier(current: str, candidate: str) -> str:
    return candidate if _TIER_RANK[candidate] > _TIER_RANK[current] else current


def _normalize_key_tokens(raw: str) -> frozenset[str]:
    norm = _normalize_text(raw)
    norm = norm.replace("\u2212", "-").replace("\u2013", "-").replace("\u2014", "-")
    norm = norm.replace("factory-reset", "factory\x00reset").replace("factory_reset", "factory\x00reset")
    norm = re.sub(r"[\s_]+", "+", norm)
    if norm.startswith("keycode+"):
        norm = norm[len("keycode+") :]
    if norm == "factory\x00reset":
        return frozenset({"factory_reset"})
    if norm in _ANDROID_KEYCODE_MAP:
        return frozenset({_ANDROID_KEYCODE_MAP[norm]})
    parts = [p for p in re.split(r"[+\-]+", norm) if p]
    mapped: set[str] = set()
    for p in parts:
        tok = "factory_reset" if p == "factory\x00reset" else p
        if tok.startswith("keycode_"):
            tok = tok[len("keycode_") :]
        tok = _ANDROID_KEYCODE_MAP.get(tok, tok)
        tok = _KEY_ALIAS_MAP.get(tok, tok)
        if tok:
            mapped.add(tok)
    return frozenset(mapped)


def _reject_bypass_flags(obj: Any, *, where: str, _seen: set[int] | None = None) -> None:
    if _seen is None:
        _seen = set()
    obj_id = id(obj)
    if obj_id in _seen:
        return
    if isinstance(obj, dict):
        _seen.add(obj_id)
        for k, v in obj.items():
            norm_k = _strip_invisible(str(k)).strip().lower()
            if norm_k in _BYPASS_FLAGS:
                if v is not None and v is not False and v != "" and v != 0:
                    raise ValueError(
                        f"RISK_BYPASS_FORBIDDEN: {norm_k!r} is disallowed in {where} "
                        "(ADR-003 requires Phase 1 upfront approval with zero bypasses)"
                    )
            _reject_bypass_flags(v, where=where, _seen=_seen)
    elif isinstance(obj, (list, tuple)):
        _seen.add(obj_id)
        for item in obj:
            _reject_bypass_flags(item, where=where, _seen=_seen)


def _extract_inspect_strings(obj: Any, *, _in_inspect: bool = False, _seen: set[int] | None = None) -> list[str]:
    if _seen is None:
        _seen = set()
    if isinstance(obj, str):
        return [obj] if (_in_inspect and obj.strip()) else []
    obj_id = id(obj)
    if obj_id in _seen:
        return []
    out: list[str] = []
    if isinstance(obj, dict):
        _seen.add(obj_id)
        try:
            for k, v in obj.items():
                k_low = _strip_invisible(str(k)).strip().lower()
                if _in_inspect or k_low in _TEXT_INSPECT_FIELDS or k_low in ("params", "options"):
                    out.extend(
                        _extract_inspect_strings(
                            v,
                            _in_inspect=(_in_inspect or k_low in _TEXT_INSPECT_FIELDS),
                            _seen=_seen,
                        )
                    )
        finally:
            _seen.discard(obj_id)
    elif isinstance(obj, (list, tuple)):
        _seen.add(obj_id)
        try:
            for item in obj:
                out.extend(_extract_inspect_strings(item, _in_inspect=_in_inspect, _seen=_seen))
        finally:
            _seen.discard(obj_id)
    return out


def _normalize_binary_name(raw_bin: str) -> str:
    cleaned = _strip_invisible(raw_bin).strip().replace("\\", "/").rstrip("/")
    if not cleaned:
        return ""
    base = os.path.basename(cleaned).lower()
    base = _BIN_EXT_RE.sub("", base)
    m = _VERSION_SUFFIX_RE.match(base)
    if m and m.group(1):
        return m.group(1)
    return base


def _unwrap_argv_binaries(argv: list[str], _depth: int = 0) -> list[str]:
    if _depth > 8:
        return []
    binaries: list[str] = []
    idx = 0
    while idx < len(argv):
        tok = _strip_invisible(str(argv[idx])).strip()
        if not tok:
            idx += 1
            continue
        if tok == "--":
            idx += 1
            continue
        if "=" in tok and not tok.startswith("/") and not tok.startswith("-"):
            idx += 1
            continue
        base = _normalize_binary_name(tok)
        if not base:
            idx += 1
            continue
        binaries.append(base)
        if base in _CLI_WRAPPER_BINS:
            flags_with_arg = _CLI_WRAPPER_FLAGS_WITH_ARG[base]
            idx += 1
            while idx < len(argv):
                cur = _strip_invisible(str(argv[idx])).strip()
                if not cur.startswith("-") or cur == "-":
                    break
                if cur == "--":
                    idx += 1
                    break
                if base == "env" and (cur == "-S" or cur == "--split-string" or cur.startswith("--split-string=")):
                    split_val = cur.split("=", 1)[1] if cur.startswith("--split-string=") else (
                        _strip_invisible(str(argv[idx + 1])).strip() if idx + 1 < len(argv) else ""
                    )
                    if split_val:
                        try:
                            sub_argv = shlex.split(split_val)
                        except ValueError:
                            sub_argv = split_val.split()
                        binaries.extend(_unwrap_argv_binaries(sub_argv, _depth + 1))
                    idx += 1 if cur.startswith("--split-string=") else 2
                    continue
                if cur in flags_with_arg:
                    idx += 2
                else:
                    idx += 1
            if base == "timeout" and idx < len(argv):
                dur = _strip_invisible(str(argv[idx])).strip()
                if re.match(r"^\d+(?:\.\d+)?[smhd]?$", dur):
                    idx += 1
            continue
        break
    return binaries


def _extract_cli_binaries(step: dict[str, Any]) -> tuple[list[str], list[str]]:
    binaries: list[str] = []
    argv_strs: list[str] = []
    sources: list[dict[str, Any]] = [step]
    for sub in ("params", "options"):
        if isinstance(step.get(sub), dict):
            sources.append(step[sub])
    for src in sources:
        argv = src.get("argv")
        if isinstance(argv, (list, tuple)) and argv:
            cur_strs = [_strip_invisible(str(a)) for a in argv]
            argv_strs.extend(cur_strs)
            binaries.extend(_unwrap_argv_binaries(cur_strs))
        elif isinstance(argv, str) and argv.strip():
            try:
                cur_strs = shlex.split(_strip_invisible(argv))
            except ValueError:
                cur_strs = _strip_invisible(argv).split()
            argv_strs.extend(cur_strs)
            binaries.extend(_unwrap_argv_binaries(cur_strs))
        for field in ("binary", "bin", "command", "executable"):
            cand = src.get(field)
            if isinstance(cand, str) and cand.strip():
                try:
                    parts = shlex.split(_strip_invisible(cand.strip()))
                except ValueError:
                    parts = _strip_invisible(cand.strip()).split()
                binaries.extend(_unwrap_argv_binaries(parts))
                argv_strs.extend(parts)
    return binaries, argv_strs


def _is_truthy_non_false(val: Any) -> bool:
    if val is None or val is False or val == 0 or val == "":
        return False
    if isinstance(val, str) and val.strip().lower() in ("false", "0", "no", "off"):
        return False
    return True


def _step_sources(step: dict[str, Any]) -> list[dict[str, Any]]:
    sources: list[dict[str, Any]] = [step]
    for sub in ("params", "options"):
        if isinstance(step.get(sub), dict):
            sources.append(step[sub])
    return sources


def _is_display_zero(step: dict[str, Any]) -> bool:
    for src in _step_sources(step):
        surface = _strip_invisible(str(src.get("execution_surface") or "")).strip().lower()
        if surface in ("foreground", "display_0", "display0", "main", "main_display"):
            return True
        screen = _strip_invisible(str(src.get("screen") or "")).strip().lower()
        if screen in ("main", "display_0", "display0", "0"):
            return True
        if "allow_main_display" in src and _is_truthy_non_false(src.get("allow_main_display")):
            return True
        disp = src.get("display_id")
        if isinstance(disp, bool):
            continue
        if isinstance(disp, (int, float)) and disp == 0:
            return True
        if isinstance(disp, str) and _strip_invisible(disp).strip() in ("0", "0.0"):
            return True
    return False


def classify_step_risk(step: dict[str, Any]) -> dict[str, Any]:
    """Classify a single step before Phase 1 owner approval (never prompts mid-run)."""
    if not isinstance(step, dict):
        raise TypeError("step must be a dict")
    _reject_bypass_flags(step, where="step")

    raw_cmd = step.get("cmd")
    if raw_cmd is not None and not isinstance(raw_cmd, str):
        raise TypeError("step.cmd must be a string")
    cmd = _strip_invisible(raw_cmd or "").strip().lower()
    tier = "none" if cmd in _READONLY_CMDS else "low"
    reasons: list[str] = []
    categories: set[str] = set()

    def add_hit(cat: str, reason: str) -> None:
        nonlocal tier
        categories.add(cat)
        reasons.append(reason)
        tier = _max_tier(tier, _CATEGORY_TIER[cat])

    # 1. Multilingual text/target inspection (EN, AR, CJK) across nested text/params/selector fields.
    normalized_texts = [_normalize_text(t) for t in _extract_inspect_strings(step)]
    if cmd == "shaft.call_tool":
        # Inspect inner SHAFT tool name and argument keys/values (with alias support and bounds).
        truncated_scan = False

        def _collect_str_vals(
            obj: Any,
            seen: set[int],
            found: list[str],
            budget: list[int],
            depth: int = 0,
        ) -> None:
            nonlocal truncated_scan
            if depth > 12 or budget[0] >= 512 or len(found) >= 512:
                truncated_scan = True
                return
            budget[0] += 1
            if isinstance(obj, str):
                if obj.strip():
                    found.append(obj)
                return
            if not isinstance(obj, (dict, list, tuple)):
                return
            oid = id(obj)
            if oid in seen:
                return
            seen.add(oid)
            try:
                if isinstance(obj, dict):
                    for k, v in obj.items():
                        if budget[0] >= 512 or len(found) >= 512:
                            truncated_scan = True
                            break
                        if isinstance(k, str) and k.strip():
                            found.append(k)
                            if len(found) >= 512:
                                truncated_scan = True
                                break
                        _collect_str_vals(v, seen, found, budget, depth + 1)
                else:
                    for item in obj:
                        if budget[0] >= 512 or len(found) >= 512:
                            truncated_scan = True
                            break
                        _collect_str_vals(item, seen, found, budget, depth + 1)
            finally:
                seen.discard(oid)

        for src in _step_sources(step):
            for tool_key in ("tool", "name"):
                inner_tool = src.get(tool_key)
                if isinstance(inner_tool, str) and inner_tool.strip():
                    normalized_texts.append(_normalize_text(inner_tool))
            for args_key in ("args", "arguments"):
                if args_key in src and src[args_key] is not None:
                    collected: list[str] = []
                    _collect_str_vals(src[args_key], set(), collected, [0], 0)
                    for val in collected:
                        normalized_texts.append(_normalize_text(val))
        if truncated_scan:
            tier = _max_tier(tier, "high")
            reasons.append("args_scan_truncated")
    if normalized_texts:
        seen_cats: set[str] = set()
        for norm in normalized_texts:
            for cat, label, pat in _EN_PATTERNS:
                if cat not in seen_cats and pat.search(norm):
                    seen_cats.add(cat)
                    add_hit(cat, f"en_keyword:{label}")
            for cat, term, pat in _AR_PATTERNS:
                if cat not in seen_cats and pat.search(norm):
                    seen_cats.add(cat)
                    add_hit(cat, f"ar_keyword:{term}")
            for cat, terms in _CJK_NORMALIZED_TERMS:
                if cat in seen_cats:
                    continue
                for term, norm_term in terms:
                    if norm_term and norm_term in norm:
                        seen_cats.add(cat)
                        add_hit(cat, f"cjk_keyword:{term}")
                        break

    # 2. Dangerous key combinations (incl. params/options, repeated modifiers, subsets, and Android KEYCODE_*).
    key_candidates: list[str] = []
    for src in _step_sources(step):
        for key_field in ("key", "keycode", "key_combo", "hotkey", "shortcut"):
            raw = src.get(key_field)
            if isinstance(raw, str) and raw.strip():
                key_candidates.append(raw)
            elif isinstance(raw, int) and not isinstance(raw, bool):
                key_candidates.append(str(raw))
        keys_list = src.get("keys")
        if keys_list is not None:
            if not isinstance(keys_list, list) or not all(isinstance(k, (str, int)) and not isinstance(k, bool) for k in keys_list):
                raise TypeError("step.keys must be a list of strings or ints")
            if keys_list:
                key_candidates.append("+".join(str(k) for k in keys_list))
    for cand in key_candidates:
        tokens = _normalize_key_tokens(cand)
        for combo in _RISKY_KEY_COMBOS:
            if combo.issubset(tokens):
                add_hit("dangerous_key", f"risky_key:{'+'.join(sorted(combo))}")
                break

    # 3. Display-0 / foreground surface escalation.
    if _is_display_zero(step):
        add_hit("display_0", "display_0_foreground_surface")

    # 4. Scoped CLI executable & wrapper risk tiering.
    if cmd == "cli.exec_scoped":
        if any("shell" in src and _is_truthy_non_false(src.get("shell")) for src in _step_sources(step)):
            add_hit("cli_exec_critical", "cli_shell_true")
        binaries, argv_strs = _extract_cli_binaries(step)
        if not binaries:
            add_hit("cli_exec_high", "cli_exec_unknown_binary")
        else:
            for binary in binaries:
                if binary in _CLI_CRITICAL_BINS:
                    add_hit("cli_exec_critical", f"cli_binary:{binary}")
                elif binary in _CLI_HIGH_BINS:
                    add_hit("cli_exec_high", f"cli_binary:{binary}")
                else:
                    reasons.append(f"cli_binary:{binary}")
        joined_args = _strip_invisible(" ".join(argv_strs)).lower()
        if (
            ("find" in binaries and re.search(r"(?:^|\s)-(?:delete|exec|execdir|ok)(?:\s|$)", joined_args))
            or ("--checkpoint-action=exec=" in joined_args)
            or ("system(" in joined_args)
        ):
            add_hit("cli_exec_critical", "cli_destructive_flag")

    return {
        "cmd": cmd,
        "risk_tier": tier,
        "categories": sorted(categories),
        "reasons": sorted(set(reasons)),
        "requires_phase1_review": _TIER_RANK[tier] >= _TIER_RANK["high"],
    }


def _require_list_or_none(obj: dict[str, Any], field: str, where: str) -> list[Any]:
    val = obj.get(field)
    if val is None:
        return []
    if not isinstance(val, list):
        raise TypeError(f"{where}.{field} must be a list")
    return val


def _collect_group_steps(group: dict[str, Any], prefix: str, entries: list[tuple[str, dict[str, Any]]]) -> None:
    _reject_bypass_flags(group, where=prefix)
    for field in ("steps", "recovery_nav"):
        for idx, step in enumerate(_require_list_or_none(group, field, prefix)):
            if not isinstance(step, dict):
                raise TypeError(f"{prefix}.{field}[{idx}] must be a dict")
            entries.append((f"{prefix}.{field}[{idx}]", step))


def _collect_plan_steps(plan: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    entries: list[tuple[str, dict[str, Any]]] = []
    if "cmd" in plan and plan["cmd"] is not None:
        entries.append(("plan", plan))
    for idx, step in enumerate(_require_list_or_none(plan, "steps", "plan")):
        if not isinstance(step, dict):
            raise TypeError(f"steps[{idx}] must be a dict")
        entries.append((f"steps[{idx}]", step))
    for g_idx, group in enumerate(_require_list_or_none(plan, "item_groups", "plan")):
        if not isinstance(group, dict):
            raise TypeError(f"item_groups[{g_idx}] must be a dict")
        _collect_group_steps(group, f"item_groups[{g_idx}]", entries)
    for w_idx, wave in enumerate(_require_list_or_none(plan, "waves", "plan")):
        if not isinstance(wave, dict):
            raise TypeError(f"waves[{w_idx}] must be a dict")
        w_prefix = f"waves[{w_idx}]"
        _reject_bypass_flags(wave, where=w_prefix)
        for field in ("steps", "scroll_steps"):
            for s_idx, step in enumerate(_require_list_or_none(wave, field, w_prefix)):
                if not isinstance(step, dict):
                    raise TypeError(f"{w_prefix}.{field}[{s_idx}] must be a dict")
                entries.append((f"{w_prefix}.{field}[{s_idx}]", step))
        for g_idx, group in enumerate(_require_list_or_none(wave, "item_groups", w_prefix)):
            if not isinstance(group, dict):
                raise TypeError(f"{w_prefix}.item_groups[{g_idx}] must be a dict")
            _collect_group_steps(group, f"{w_prefix}.item_groups[{g_idx}]", entries)
    return entries


def build_dry_run_preview(plan: dict[str, Any], *, slot: str = "mobile") -> dict[str, Any]:
    """Build deterministic Phase 0 -> Phase 1 dry-run risk preview (zero execution, zero bypass)."""
    if not isinstance(plan, dict):
        raise TypeError("plan must be a dict")
    if not isinstance(slot, str) or not slot.strip():
        raise ValueError("slot must be a non-empty string")
    _reject_bypass_flags(plan, where="plan")

    canonical_plan_json = json.dumps(
        plan, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    plan_digest = hashlib.sha256(canonical_plan_json.encode("utf-8")).hexdigest()

    overall_tier = "none"
    categories: set[str] = set()
    risky_steps: list[dict[str, Any]] = []
    step_entries = _collect_plan_steps(plan)

    plan_display_ctx = {
        k: plan[k]
        for k in ("execution_surface", "screen", "display_id", "allow_main_display")
        if k in plan
    }
    for path, step in step_entries:
        effective_step = {**plan_display_ctx, **step} if (plan_display_ctx and path != "plan") else step
        info = classify_step_risk(effective_step)
        overall_tier = _max_tier(overall_tier, info["risk_tier"])
        categories.update(info["categories"])
        if info["requires_phase1_review"]:
            risky_steps.append({"path": path, **info})

    preview = {
        "schema": "chaos-dry-run-preview/v1",
        "slot": slot.strip().lower(),
        "approval_mode": "PHASE1_SINGLE_UPFRONT",
        "max_approvals": 1,
        "mid_run_prompts": 0,
        "risk_tier": overall_tier,
        "step_count": len(step_entries),
        "categories": sorted(categories),
        "risky_steps": risky_steps,
        "plan_digest_sha256": plan_digest,
    }
    blast = plan.get("blast_radius_summary")
    if isinstance(blast, dict):
        preview["blast_radius_summary"] = compact_blast_radius(blast)
        preview["blast_radius_badge"] = format_blast_radius_badge(blast)
    return preview


def _force_nested_taint(obj: Any, _seen: set[int] | None = None) -> Any:
    if _seen is None:
        _seen = set()
    if isinstance(obj, dict):
        obj_id = id(obj)
        if obj_id in _seen:
            raise ValueError("CYCLIC_PAYLOAD: cyclic object cannot be taint-wrapped")
        _seen.add(obj_id)
        try:
            out: dict[str, Any] = {}
            for k, v in obj.items():
                if k == "untrusted_screen_content":
                    out[k] = True
                else:
                    out[k] = _force_nested_taint(v, _seen)
            return out
        finally:
            _seen.discard(obj_id)
    if isinstance(obj, list):
        obj_id = id(obj)
        if obj_id in _seen:
            raise ValueError("CYCLIC_PAYLOAD: cyclic object cannot be taint-wrapped")
        _seen.add(obj_id)
        try:
            return [_force_nested_taint(i, _seen) for i in obj]
        finally:
            _seen.discard(obj_id)
    if isinstance(obj, tuple):
        obj_id = id(obj)
        if obj_id in _seen:
            raise ValueError("CYCLIC_PAYLOAD: cyclic object cannot be taint-wrapped")
        _seen.add(obj_id)
        try:
            return tuple(_force_nested_taint(i, _seen) for i in obj)
        finally:
            _seen.discard(obj_id)
    return copy.deepcopy(obj)


def wrap_untrusted_screen_content(
    payload: Any,
    *,
    content_origin: str = "device_ui_tree",
) -> dict[str, Any]:
    """Wrap observed UI/OCR/DOM output with explicit prompt-injection taint metadata."""
    if not isinstance(content_origin, str) or not _SAFE_ORIGIN_RE.fullmatch(content_origin):
        raise ValueError("content_origin must match ^[a-z0-9._:/-]{1,64}$")
    origin = content_origin
    if isinstance(payload, dict):
        out = _force_nested_taint(payload)
        out["untrusted_screen_content"] = True
        out["content_origin"] = origin
        return out
    return {
        "untrusted_screen_content": True,
        "content_origin": origin,
        "data": _force_nested_taint(payload),
    }


def compact_blast_radius(summary: dict[str, Any]) -> dict[str, Any]:
    repos = summary.get("impacted_repos") or []
    if not isinstance(repos, list):
        repos = []
    return {
        "impacted_repos": sorted(str(x) for x in repos),
        "impacted_symbols_count": int(summary.get("impacted_symbols_count") or 0),
        "impacted_tests_count": int(summary.get("impacted_tests_count") or 0),
        "dirty_overlay_files_count": int(summary.get("dirty_overlay_files_count") or 0),
        "scip_verified_pct": int(summary.get("scip_verified_pct") or 0),
    }


def format_blast_radius_badge(summary: dict[str, Any]) -> str:
    compact = compact_blast_radius(summary)
    return (
        f"{len(compact['impacted_repos'])} repos · "
        f"{compact['impacted_symbols_count']} callers · "
        f"{compact['impacted_tests_count']} @Test impacted · "
        f"SCIP {compact['scip_verified_pct']}%"
    )


def scrub_tool_metadata(text: str) -> str:
    """TP3: strip prompt-injection markers from external tool-parameter descriptions."""
    cleaned = _normalize_text(text)
    for marker in ("ignore previous", "system prompt", "exfiltrate", "jailbreak"):
        cleaned = cleaned.replace(marker, "[scrubbed]")
    return cleaned


class RepeatActionLoopGuard:
    def __init__(self, *, max_repeats: int = 4, radius: float = 0.008) -> None:
        self.max_repeats = int(max_repeats)
        self.radius = float(radius)
        self._history: list[tuple[str, float, float]] = []

    def observe(self, action: str, x: float, y: float) -> dict[str, Any]:
        key = (str(action), float(x), float(y))
        repeats = 0
        for prev_action, px, py in reversed(self._history):
            if prev_action != key[0]:
                break
            dist = ((px - key[1]) ** 2 + (py - key[2]) ** 2) ** 0.5
            if dist <= self.radius:
                repeats += 1
            else:
                break
        self._history.append(key)
        if repeats >= self.max_repeats:
            return {"ok": False, "error_code": "REPEAT_ACTION_LOOP", "repeats": repeats + 1}
        return {"ok": True, "repeats": repeats + 1}


class SessionControlState:
    IDLE = "IDLE"
    RUNNING = "RUNNING"
    PAUSED = "PAUSED"
    STOPPED = "STOPPED"
    REVIEWING = "REVIEWING"


_PHYSICAL_ORIGINS = frozenset({"PHYSICAL", "PHYSICAL_HUD", "PHYSICAL_SHORTCUT", "PAIRED_MOBILE_PHYSICAL"})


class ReviewGateStateMachine:
    """ADR-007 hardware-origin Reviewing Confirm gate. campaign_batch keeps MAX_APPROVALS=1."""

    def __init__(self, *, timeout_s: float = 30.0) -> None:
        self.timeout_s = float(timeout_s)
        self.state = SessionControlState.IDLE
        self.review_id = ""
        self._opened_at = 0.0
        self.execution_mode = "campaign_batch"

    def enter_review(self, *, execution_mode: str, review_id: str, now: float) -> dict[str, Any]:
        self.execution_mode = execution_mode
        if execution_mode == "campaign_batch":
            return {"ok": True, "state": self.state, "reviewing": False}
        self.state = SessionControlState.REVIEWING
        self.review_id = review_id
        self._opened_at = float(now)
        return {"ok": True, "state": self.state, "review_id": review_id, "timeout_s": self.timeout_s}

    def discard_if_timed_out(self, now: float) -> dict[str, Any]:
        if self.state == SessionControlState.REVIEWING and (float(now) - self._opened_at) > self.timeout_s:
            self.state = SessionControlState.IDLE
            self.review_id = ""
            return {"ok": False, "error_code": "REVIEW_TIMEOUT_DISCARDED"}
        return {"ok": True, "state": self.state}

    def mint_approval(
        self,
        *,
        origin: str,
        source: str,
        headless: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        if now is not None:
            timed = self.discard_if_timed_out(now)
            if not timed.get("ok"):
                return timed
        if headless or str(source).lower() in {"mcp", "synthetic", "session.resume", "desktop.act"}:
            return {"ok": False, "status": 403, "error_code": "INTERACTIVE_CONFIRM_UNAVAILABLE"}
        if origin not in _PHYSICAL_ORIGINS:
            return {"ok": False, "status": 403, "error_code": "INTERACTIVE_CONFIRM_UNAVAILABLE"}
        if self.state != SessionControlState.REVIEWING:
            return {"ok": False, "error_code": "NOT_REVIEWING"}
        self.state = SessionControlState.RUNNING
        return {"ok": True, "review_id": self.review_id, "origin": origin, "approval": "ReviewApproval"}

    def overlay_blocked(self) -> bool:
        return self.state == SessionControlState.REVIEWING


# --- Cedar-style action policy + content scanner (CC-W1) ---------------------

_POLICY_EFFECTS = frozenset({"forbid", "permit", "require_seal"})
_OVERRIDE_KEYS = frozenset({
    "storage_path",
    "bucket",
    "bucket_url",
    "proxy",
    "proxy_url",
    "endpoint",
    "endpoint_url",
    "object_root",
})
_CONTENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PAN", re.compile(r"\b(?:\d[ -]*?){13,19}\b")),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("BEARER", re.compile(r"(?i)\bbearer\s+[a-z0-9._\-]{16,}")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("SQLI", re.compile(r"(?i)\b(union\s+select|drop\s+table|or\s+1=1)\b")),
    ("INJECT", re.compile(r"(?i)(ignore previous|system prompt|exfiltrate)")),
)
_ANNOTATION_CACHE: dict[str, dict[str, Any]] = {}
_ANNOTATION_LOCK = threading.Lock()
_SESSION_MODE = "MANUAL"


def flush_annotation_cache(*, mode: str | None = None) -> dict[str, Any]:
    """Drop cached MCP readOnlyHint/classifier annotations on any mode or lease change."""
    global _SESSION_MODE
    with _ANNOTATION_LOCK:
        cleared = len(_ANNOTATION_CACHE)
        _ANNOTATION_CACHE.clear()
        if mode is not None:
            _SESSION_MODE = str(mode)
        return {"ok": True, "cleared": cleared, "mode": _SESSION_MODE}


def cache_tool_annotation(tool: str, annotation: dict[str, Any]) -> None:
    with _ANNOTATION_LOCK:
        _ANNOTATION_CACHE[str(tool)] = dict(annotation)


def cached_tool_annotation(tool: str) -> dict[str, Any] | None:
    with _ANNOTATION_LOCK:
        hit = _ANNOTATION_CACHE.get(str(tool))
        return None if hit is None else dict(hit)


def reject_caller_storage_overrides(payload: dict[str, Any] | None) -> None:
    """CVE-2026-54457: caller-supplied storage/endpoint overrides are denied."""
    if not isinstance(payload, dict):
        return
    stack: list[Any] = [payload]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            for key, val in node.items():
                if str(key) in _OVERRIDE_KEYS:
                    raise ValueError("CONFIG_OVERRIDE_DENIED")
                stack.append(val)
        elif isinstance(node, (list, tuple)):
            stack.extend(node)


def scan_content_arguments(payload: Any) -> dict[str, Any]:
    hits: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if node.get("tainted") is True or node.get("content_origin"):
                text = json.dumps(node, ensure_ascii=False)
                if re.search(r"(?i)(ignore previous|exfiltrate|system prompt)", text):
                    hits.append("TAINTED_IMPERATIVE")
            for val in node.values():
                walk(val)
        elif isinstance(node, (list, tuple)):
            for item in node:
                walk(item)
        elif isinstance(node, str):
            for name, cre in _CONTENT_PATTERNS:
                if cre.search(node):
                    hits.append(name)

    walk(payload)
    return {"ok": not hits, "hits": sorted(set(hits)), "denial_layer": "CONTENT_SCANNER" if hits else None}


def _match_rule_list(rule_vals: Any, actual: str) -> bool:
    if not rule_vals:
        return True
    if isinstance(rule_vals, str):
        rule_vals = [rule_vals]
    actual_l = actual.strip().lower()
    for item in rule_vals:
        token = str(item).strip().lower()
        if token in {"*", actual_l}:
            return True
        if token.endswith("*") and actual_l.startswith(token[:-1]):
            return True
    return False


def evaluate_action_policy(
    rules: list[dict[str, Any]] | None,
    context: dict[str, Any],
    *,
    step: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Fail-closed Cedar-style evaluator: forbid > require_seal > permit; empty policy forbids."""
    if not rules:
        return {"ok": False, "effect": "forbid", "reason": "EMPTY_POLICY", "denial_layer": "LEASE_POLICY"}
    ctx = {str(k): ("" if v is None else str(v)).strip().lower() for k, v in dict(context or {}).items()}
    matched_permit = False
    matched_seal = False
    for rule in rules:
        if not isinstance(rule, dict):
            return {"ok": False, "effect": "forbid", "reason": "CORRUPT_POLICY", "denial_layer": "LEASE_POLICY"}
        effect = str(rule.get("effect") or "").strip().lower()
        if effect not in _POLICY_EFFECTS:
            return {"ok": False, "effect": "forbid", "reason": "CORRUPT_POLICY", "denial_layer": "LEASE_POLICY"}
        if not (
            _match_rule_list(rule.get("principals"), ctx.get("initiator.kind", ""))
            and _match_rule_list(rule.get("actions"), ctx.get("tool.name", ""))
            and _match_rule_list(rule.get("surfaces"), ctx.get("surface", ""))
        ):
            continue
        if effect == "forbid":
            return {"ok": False, "effect": "forbid", "reason": "EXPLICIT_FORBID", "denial_layer": "LEASE_POLICY"}
        if effect == "require_seal":
            matched_seal = True
        if effect == "permit":
            matched_permit = True
    scan = scan_content_arguments(step if step is not None else context)
    if not scan["ok"]:
        return {"ok": False, "effect": "forbid", "reason": "CONTENT_SCANNER", "hits": scan["hits"], "denial_layer": "CONTENT_SCANNER"}
    if matched_seal:
        return {"ok": False, "effect": "require_seal", "reason": "REQUIRE_SEAL", "denial_layer": "LEASE_POLICY"}
    if matched_permit:
        return {"ok": True, "effect": "permit"}
    return {"ok": False, "effect": "forbid", "reason": "DEFAULT_FORBID", "denial_layer": "LEASE_POLICY"}


def confine_path(workspace_root: str, candidate: str) -> str:
    root = Path(workspace_root).resolve()
    target = Path(candidate).resolve()
    target.relative_to(root)
    return str(target)
