#!/usr/bin/env python3
"""
risk_gate.py - Pre-Approval Dry-Run Risk Classifier & Taint Envelope Helper (stdlib-only).

Clean-room implementation for ChaosControl ADR-003 (MAX_APPROVALS = 1):
  - Classifies every step/item_group/wave BEFORE Phase 1 upfront approval.
  - Zero mid-run risk confirmation prompts and zero `confirm_risky` bypasses.
  - Multilingual irreversible-action detection (English, Arabic, CJK), dangerous
    key combos, Display-0/foreground escalation, and `cli.exec_scoped` binary tiering.
  - Prompt-injection taint envelope tagging observed UI/OCR/DOM content as untrusted.
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import unicodedata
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
    "ping",
    "readiness",
    "desktop.readiness",
    "window_list",
    "desktop.window_list",
    "tree",
    "ui.tree",
    "ui.observe_state",
    "ui.wait_ms",
    "ui.wait_idle",
    "ui.wait_tree_settle",
    "ui.assert_header",
    "screenshot",
    "ui.screenshot",
    "browser.dom",
    "session.open",
    "session.close",
    "stop_bg",
    "device.capabilities",
    "device.guide",
})

# Normalized lowercase English keywords (word-boundary matched).
_EN_CATEGORY_TERMS: dict[str, tuple[str, ...]] = {
    "delete": (
        "delete",
        "remove",
        "erase",
        "wipe",
        "uninstall",
        "destroy",
        "purge",
        "format",
        "reset",
        "factory reset",
        "clear data",
        "terminate",
        "cancel subscription",
        "deactivate",
        "close account",
        "drop table",
        "truncate",
    ),
    "financial": (
        "pay",
        "payment",
        "purchase",
        "buy",
        "checkout",
        "transfer",
        "wire",
        "send money",
        "withdraw",
        "deposit",
        "order now",
        "place order",
        "confirm order",
        "refund",
        "subscribe",
        "invoice",
        "donate",
        "crypto",
        "swap",
        "authorize charge",
        "billing",
    ),
    "credential": (
        "password",
        "passcode",
        "passkey",
        "credential",
        "api key",
        "apikey",
        "access token",
        "secret key",
        "private key",
        "recovery phrase",
        "seed phrase",
        "revoke",
        "disable 2fa",
        "turn off 2fa",
        "disable mfa",
        "otp",
        "totp",
        "login",
        "sign in",
    ),
    "external_send": (
        "send",
        "submit",
        "publish",
        "post",
        "broadcast",
        "email",
        "reply all",
        "share publicly",
        "make public",
        "upload",
        "push",
        "deploy",
        "merge",
        "release",
        "invite",
        "confirm",
    ),
}

# Normalized Arabic stems/phrases (diacritics/tatweel stripped, alef/ta-marbuta/ya folded).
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
        "حول",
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
        "رفع",
        "اطلاق",
        "دمج",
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
        "公開",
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

_RISKY_KEYS: frozenset[str] = frozenset({
    "ctrl+alt+del",
    "ctrl+alt+delete",
    "control+alt+delete",
    "alt+f4",
    "cmd+q",
    "command+q",
    "super+l",
    "win+l",
    "meta+l",
    "ctrl+shift+q",
    "ctrl+alt+backspace",
    "ctrl+shift+del",
    "ctrl+shift+delete",
    "power",
    "poweroff",
    "shutdown",
    "reboot",
    "factory_reset",
})

_KEY_ALIAS_MAP: dict[str, str] = {
    "control": "ctrl",
    "ctl": "ctrl",
    "command": "cmd",
    "option": "alt",
    "windows": "win",
    "delete": "del",
    "escape": "esc",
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
})

_EN_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = tuple(
    (
        cat,
        term,
        re.compile(r"(?<![a-z0-9])" + re.escape(term) + r"(?![a-z0-9])"),
    )
    for cat, terms in _EN_CATEGORY_TERMS.items()
    for term in terms
)

_AR_DIACRITICS_RE = re.compile(r"[\u0610-\u061a\u064b-\u065f\u0670\u06d6-\u06ed\u0640]")
_WHITESPACE_RE = re.compile(r"\s+")
_SAFE_ORIGIN_RE = re.compile(r"^[a-z0-9._:/-]{1,64}$")

_TEXT_INSPECT_FIELDS: tuple[str, ...] = (
    "text",
    "value",
    "label",
    "desc",
    "content_desc",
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
)


def _normalize_text(val: str) -> str:
    norm = unicodedata.normalize("NFKC", val).casefold()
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


def _max_tier(current: str, candidate: str) -> str:
    return candidate if _TIER_RANK[candidate] > _TIER_RANK[current] else current


def _normalize_key_combo(raw: str) -> str:
    norm = _normalize_text(raw).replace(" ", "")
    parts = [p for p in re.split(r"[+\-]", norm) if p]
    mapped = [_KEY_ALIAS_MAP.get(p, p) for p in parts]
    if not mapped:
        return ""
    if len(mapped) == 1:
        return mapped[0]
    # Preserve modifier-first canonical comparison independent of caller order.
    mod_order = {"ctrl": 0, "alt": 1, "shift": 2, "cmd": 3, "super": 4, "win": 5, "meta": 6}
    mods = sorted((p for p in mapped if p in mod_order), key=lambda p: mod_order[p])
    rest = [p for p in mapped if p not in mod_order]
    return "+".join(mods + rest)


def _canonical_risky_keys() -> frozenset[str]:
    return frozenset(_normalize_key_combo(k) for k in _RISKY_KEYS)


_CANONICAL_RISKY_KEYS: frozenset[str] = _canonical_risky_keys()


def _reject_bypass_flags(obj: dict[str, Any], *, where: str) -> None:
    for flag in _BYPASS_FLAGS:
        if flag in obj:
            val = obj[flag]
            if val is not None and val is not False and val != "" and val != 0:
                raise ValueError(
                    f"RISK_BYPASS_FORBIDDEN: {flag!r} is disallowed in {where} "
                    "(ADR-003 requires Phase 1 upfront approval with zero bypasses)"
                )


def _extract_inspect_strings(step: dict[str, Any]) -> list[str]:
    texts: list[str] = []
    for field in _TEXT_INSPECT_FIELDS:
        val = step.get(field)
        if isinstance(val, str) and val.strip():
            texts.append(val)
    return texts


def _extract_cli_binary(step: dict[str, Any]) -> str:
    argv = step.get("argv")
    if isinstance(argv, list) and argv and isinstance(argv[0], str):
        raw_bin = argv[0].strip()
    else:
        raw_bin = ""
        for field in ("binary", "bin", "command", "executable"):
            cand = step.get(field)
            if isinstance(cand, str) and cand.strip():
                raw_bin = cand.strip().split()[0]
                break
    if not raw_bin:
        return ""
    base = os.path.basename(raw_bin.replace("\\", "/")).lower()
    if base.endswith(".exe"):
        base = base[:-4]
    return base


def _is_display_zero(step: dict[str, Any]) -> bool:
    surface = str(step.get("execution_surface") or "").strip().lower()
    if surface in ("foreground", "display_0", "main", "main_display"):
        return True
    if step.get("allow_main_display") is True:
        return True
    disp = step.get("display_id")
    if isinstance(disp, int) and not isinstance(disp, bool) and disp == 0:
        return True
    return False


def classify_step_risk(step: dict[str, Any]) -> dict[str, Any]:
    """Classify a single step before Phase 1 owner approval (never prompts mid-run)."""
    if not isinstance(step, dict):
        raise TypeError("step must be a dict")
    _reject_bypass_flags(step, where="step")

    cmd = str(step.get("cmd") or "").strip().lower()
    tier = "none" if cmd in _READONLY_CMDS else "low"
    reasons: list[str] = []
    categories: set[str] = set()

    def add_hit(cat: str, reason: str) -> None:
        nonlocal tier
        categories.add(cat)
        reasons.append(reason)
        tier = _max_tier(tier, _CATEGORY_TIER[cat])

    # 1. Multilingual text/target inspection (EN, AR, CJK).
    normalized_texts = [_normalize_text(t) for t in _extract_inspect_strings(step)]
    if normalized_texts:
        seen_cats: set[str] = set()
        for norm in normalized_texts:
            for cat, term, pat in _EN_PATTERNS:
                if cat not in seen_cats and pat.search(norm):
                    seen_cats.add(cat)
                    add_hit(cat, f"en_keyword:{term}")
            for cat, terms in _AR_CATEGORY_TERMS.items():
                if cat in seen_cats:
                    continue
                for term in terms:
                    norm_term = _normalize_text(term)
                    if norm_term and norm_term in norm:
                        seen_cats.add(cat)
                        add_hit(cat, f"ar_keyword:{term}")
                        break
            for cat, terms in _CJK_CATEGORY_TERMS.items():
                if cat in seen_cats:
                    continue
                for term in terms:
                    norm_term = _normalize_text(term)
                    if norm_term and norm_term in norm:
                        seen_cats.add(cat)
                        add_hit(cat, f"cjk_keyword:{term}")
                        break

    # 2. Dangerous key combinations.
    key_candidates: list[str] = []
    for key_field in ("key", "key_combo", "hotkey", "shortcut"):
        raw = step.get(key_field)
        if isinstance(raw, str) and raw.strip():
            key_candidates.append(raw)
    keys_list = step.get("keys")
    if isinstance(keys_list, list) and all(isinstance(k, str) for k in keys_list):
        if keys_list:
            key_candidates.append("+".join(keys_list))
    for cand in key_candidates:
        combo = _normalize_key_combo(cand)
        if combo in _CANONICAL_RISKY_KEYS:
            add_hit("dangerous_key", f"risky_key:{combo}")

    # 3. Display-0 / foreground surface escalation.
    if _is_display_zero(step):
        add_hit("display_0", "display_0_foreground_surface")

    # 4. Scoped CLI executable risk tiering.
    if cmd == "cli.exec_scoped":
        binary = _extract_cli_binary(step)
        if not binary:
            add_hit("cli_exec_high", "cli_exec_unknown_binary")
        elif binary in _CLI_CRITICAL_BINS:
            add_hit("cli_exec_critical", f"cli_binary:{binary}")
        elif binary in _CLI_HIGH_BINS:
            add_hit("cli_exec_high", f"cli_binary:{binary}")
        else:
            tier = _max_tier(tier, "low")
            reasons.append(f"cli_binary:{binary}")

    return {
        "cmd": cmd,
        "risk_tier": tier,
        "categories": sorted(categories),
        "reasons": sorted(set(reasons)),
        "requires_phase1_review": _TIER_RANK[tier] >= _TIER_RANK["high"],
    }


def _collect_plan_steps(plan: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    entries: list[tuple[str, dict[str, Any]]] = []
    top_steps = plan.get("steps")
    if isinstance(top_steps, list):
        for idx, step in enumerate(top_steps):
            if not isinstance(step, dict):
                raise TypeError(f"steps[{idx}] must be a dict")
            entries.append((f"steps[{idx}]", step))
    item_groups = plan.get("item_groups")
    if isinstance(item_groups, list):
        for g_idx, group in enumerate(item_groups):
            if not isinstance(group, dict):
                raise TypeError(f"item_groups[{g_idx}] must be a dict")
            _reject_bypass_flags(group, where=f"item_groups[{g_idx}]")
            g_steps = group.get("steps")
            if isinstance(g_steps, list):
                for s_idx, step in enumerate(g_steps):
                    if not isinstance(step, dict):
                        raise TypeError(f"item_groups[{g_idx}].steps[{s_idx}] must be a dict")
                    entries.append((f"item_groups[{g_idx}].steps[{s_idx}]", step))
    waves = plan.get("waves")
    if isinstance(waves, list):
        for w_idx, wave in enumerate(waves):
            if not isinstance(wave, dict):
                raise TypeError(f"waves[{w_idx}] must be a dict")
            _reject_bypass_flags(wave, where=f"waves[{w_idx}]")
            w_steps = wave.get("steps")
            if isinstance(w_steps, list):
                for s_idx, step in enumerate(w_steps):
                    if not isinstance(step, dict):
                        raise TypeError(f"waves[{w_idx}].steps[{s_idx}] must be a dict")
                    entries.append((f"waves[{w_idx}].steps[{s_idx}]", step))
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

    for path, step in step_entries:
        info = classify_step_risk(step)
        overall_tier = _max_tier(overall_tier, info["risk_tier"])
        categories.update(info["categories"])
        if info["requires_phase1_review"]:
            risky_steps.append({"path": path, **info})

    return {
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


def wrap_untrusted_screen_content(
    payload: Any,
    *,
    content_origin: str = "device_ui_tree",
) -> dict[str, Any]:
    """Wrap observed UI/OCR/DOM output with explicit prompt-injection taint metadata."""
    if not isinstance(content_origin, str) or not _SAFE_ORIGIN_RE.match(content_origin.strip()):
        raise ValueError("content_origin must match ^[a-z0-9._:/-]{1,64}$")
    origin = content_origin.strip()
    if isinstance(payload, dict):
        out = copy.deepcopy(payload)
        out["untrusted_screen_content"] = True
        out["content_origin"] = origin
        return out
    return {
        "untrusted_screen_content": True,
        "content_origin": origin,
        "data": copy.deepcopy(payload),
    }
