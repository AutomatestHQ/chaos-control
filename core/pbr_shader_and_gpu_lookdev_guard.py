# SPDX-License-Identifier: MIT
"""Zero-trust PBR look-dev and GLES 3.2 shader sandbox guard (MAX_APPROVALS = 1)."""
from __future__ import annotations

import errno
import math
import os
from pathlib import Path
import re
import secrets
import stat
from typing import Any, Mapping
import unicodedata

from core.live_dcc_editor_mcp_firewall_guard import _PROTO_REL_URL_RE, _check_spdx, _normalize_text
from core.safe_fs import atomic_write_regular_file, is_link_or_junction
from core.spatial_3d_sandbox_and_asset_guard import _FORBIDDEN_SPDX_TOKENS
from core.three_d_lease import THERMAL_PAUSE_C, VRAM_BUDGET_MIB

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0

MAX_VRAM_BUDGET_MIB = VRAM_BUDGET_MIB
MIN_FREE_VRAM_HEADROOM_MIB = 1536
MAX_GLES32_SAMPLERS = 16
MAX_GLES32_LOOP_ITERS = 64
MAX_SHADER_SOURCE_BYTES = 256 * 1024
MAX_WCAG_BLOOM_HZ = 3.0
MIN_MOBILE_ROUGHNESS = 0.045
MEDIUMP_FP16_MAX = 65504.0
PREVENT_DIV0 = 7.7e-6

PHASE0_READONLY_PBR_OPS: frozenset[str] = frozenset({
    "pbr.inspect_shader",
    "pbr.check_colorspace",
    "pbr.audit_spdx",
    "pbr.estimate_vram",
})
LEASED_PBR_BAKE_OPS: frozenset[str] = frozenset({
    "pbr.bake_orm_tile",
    "pbr.bake_caustics_lut",
    "pbr.compile_preset",
})

BLOCKED_LICENSE_PREFIXES: tuple[str, ...] = tuple(dict.fromkeys((
    *_FORBIDDEN_SPDX_TOKENS,
    "CC-BY-SA",
    "CC-BY-ND",
    "SSPL",
    "BUSL",
    "MPL",
    "EPL",
    "CDDL",
    "NOASSERTION",
    "NONE",
    "UNKNOWN",
    "BLENDER_DERIVATIVE_PROVENANCE_TAINT",
    "UE_CUSTOM_EULA",
)))

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

_LINEAR_COLORSPACES: frozenset[str] = frozenset({"linear", "nocolorspace", "none"})
_LINEAR_COLORSPACE_KEYS: tuple[str, ...] = (
    "data_texture_colorspace",
    "orm_colorspace",
    "normal_colorspace",
)

_EXTRA_BLOCKED_SPDX_RE = re.compile(
    r"(?:\bUE[-_\s]*CUSTOM[-_\s]*EULA\b"
    r"|\bCUSTOM[-_\s]*EULA\b"
    r"|\bCC[-_\s]*BY[-_\s]*(?:SA|NC|ND)\b"
    r"|\bDERIVATIVE[-_\s]*PROVENANCE[-_\s]*TAINT\b"
    r"|\bPROPRIETARY\b)"
)
_GLSL_OUT_BUILTINS: frozenset[str] = frozenset({
    "frexp", "modf", "uaddCarry", "usubBorrow", "umulExtended", "imulExtended",
})
_EXTRA_BLOCKED_SPDX_TOKENS: frozenset[str] = frozenset({
    "NOASSERTION", "NONE", "UNKNOWN", "PROPRIETARY",
})
_EXTRA_BLOCKED_SPDX_FOLDED: tuple[str, ...] = (
    "CCBYSA",
    "CCBYNC",
    "CCBYND",
    "PROPRIETARY",
    "CUSTOMEULA",
    "UECUSTOMEULA",
    "DERIVATIVEPROVENANCETAINT",
    "BLENDERDERIVATIVEPROVENANCETAINT",
)
_SPDX_HEADER_RE = re.compile(
    r"(?:spdx[-_\s]*license[-_\s]*identifier|@license)\s*[:=]\s*([^\r\n]+)",
    re.IGNORECASE,
)
_REMOTE_URL_RE = re.compile(
    r"(?<![a-z0-9+.-])(?:(?:https?|ftp|wss?|file)://"
    r"|data:(?:[a-z0-9.+-]+/[a-z0-9.+-]+|[a-z0-9.+-]+(?=;))?(?:;[ \t]*[a-z0-9.+_=-]+)*,)"
    r"|(?:^|[\s(=,;\"'])//(?![/])(?:[a-z0-9-]+(?:\.[a-z0-9-]+)+|\[::1\]):\d{1,5}(?=[/?#\s\"')&;|]|$)",
    re.IGNORECASE,
)
_GLES32_VERSION_RE = re.compile(r"^\s*#version[ \t]+320[ \t]+es[ \t]*(?:\n|$)")
_SAMPLER_TYPE_RE = re.compile(r"^[iu]?sampler[a-z0-9_]*$", re.IGNORECASE)
_STRICT_SAMPLER_INT_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|\d+)$")
_STRICT_LOOP_INT_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|\d+)[uU]?$")
_FLOAT_CONST_NUM_RE = re.compile(r"^(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?[fF]?$")
_ONE_FLOAT_RE = re.compile(r"^1(?:\.0*)?[fF]?$")
_FP16_GUARD_TOKEN_RE = re.compile(r"(?<![0-9.])(?:65504(?:\.0+)?|0\.045)(?![0-9])")
_GGX_VAR_RE = re.compile(r"^(?:ndoth|nh|n_dot_h|n_h|dotnh)$", re.IGNORECASE)

_TWO_CHAR_OPS: frozenset[str] = frozenset({
    "<=", ">=", "==", "!=", "&&", "||", "++", "--",
    "+=", "-=", "*=", "/=", "%=", "<<", ">>", "&=", "|=", "^=",
})
_ONE_CHAR_OPS: frozenset[str] = frozenset(";,(){}[]=<>+-*/%&|^!~?:.")
_ASSIGN_MUT_OPS: frozenset[str] = frozenset({
    "=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "|=", "^=", "++", "--",
})
_UNIFORM_QUALIFIERS: frozenset[str] = frozenset({
    "lowp", "mediump", "highp", "coherent", "volatile", "restrict",
    "readonly", "writeonly", "invariant", "precise", "flat", "smooth", "centroid",
})
_PREC_QUALIFIERS: frozenset[str] = frozenset({"lowp", "mediump", "highp"})
_LOOP_INT_TYPES: frozenset[str] = frozenset({"int", "uint"})
_MAX_LOOP_NESTING_DEPTH = 16
_MAX_GLSL_INT_BOUND = 0x7FFFFFFF


def _has_control_or_cf(text: str) -> bool:
    return any(
        ord(ch) < 32
        or 0x7F <= ord(ch) <= 0x9F
        or ch == "\u180e"
        or unicodedata.category(ch) in ("Cc", "Cf")
        for ch in text
    )


def _require_bool(val: Any, name: str) -> bool:
    if type(val) is not bool:
        raise ValueError(f"INVALID_FLAG_TYPE:{name}")
    return val


def _require_strict_int(val: Any, name: str, *, allow_negative: bool = False) -> int:
    if type(val) is not int:
        raise ValueError(f"INVALID_INT_POLICY:{name}")
    if not allow_negative and val < 0:
        raise ValueError(f"INVALID_INT_POLICY:{name}")
    return val


def _require_finite_number(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"INVALID_NUMERIC_POLICY:{name}")
    try:
        num = float(val)
    except OverflowError as exc:
        raise ValueError(f"INVALID_NUMERIC_POLICY:{name}") from exc
    if not math.isfinite(num):
        raise ValueError(f"INVALID_NUMERIC_POLICY:{name}")
    return num


def _verify_spdx_allowed(raw_spdx: Any) -> str:
    if not isinstance(raw_spdx, str) or _has_control_or_cf(raw_spdx):
        raise ValueError("SHADER_SPDX_BLOCKED:invalid")
    norm = _normalize_text(raw_spdx).upper().strip()
    if not norm:
        raise ValueError("SHADER_SPDX_BLOCKED:empty")
    err = _check_spdx(norm)
    if err is not None:
        raise ValueError(f"SHADER_SPDX_BLOCKED:{norm}")
    segments = [seg for seg in re.split(r"[^A-Z0-9]+", norm) if seg]
    clause_folded = [re.sub(r"[-_]+", "", tok) for tok in re.split(r"[\s():]+", norm) if tok]
    folded = re.sub(r"[-_\s]+", "", norm)
    if (
        _EXTRA_BLOCKED_SPDX_RE.search(norm)
        or any(tok in folded for tok in _EXTRA_BLOCKED_SPDX_FOLDED)
        or any(tok in _EXTRA_BLOCKED_SPDX_TOKENS for tok in clause_folded)
        or any(seg in _EXTRA_BLOCKED_SPDX_TOKENS for seg in segments)
        or any(norm.startswith(p) for p in BLOCKED_LICENSE_PREFIXES)
    ):
        raise ValueError(f"SHADER_SPDX_BLOCKED:{norm}")
    return norm


def _splice_line_continuations(source: str) -> str:
    out: list[str] = []
    for ch in source:
        if ch == "\n" and out and out[-1] == "\\":
            out.pop()
            continue
        out.append(ch)
    return "".join(out)


def _strip_glsl_comments(source: str) -> str:
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
        elif ch == "/" and nxt == "*":
            i += 2
            newlines = 0
            closed = False
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    i += 2
                    closed = True
                    break
                if source[i] == "\n":
                    newlines += 1
                i += 1
            if not closed:
                raise ValueError("GLES32_UNCLOSED_COMMENT")
            out.append("\n" * newlines if newlines else " ")
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _tokenize_glsl(code: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(code)
    while i < n:
        ch = code[i]
        if ch in " \t\n\r\f\v":
            i += 1
            continue
        if ("A" <= ch <= "Z") or ("a" <= ch <= "z") or ch == "_":
            start = i
            i += 1
            while i < n and (
                ("A" <= code[i] <= "Z")
                or ("a" <= code[i] <= "z")
                or ("0" <= code[i] <= "9")
                or code[i] == "_"
            ):
                i += 1
            tokens.append(("IDENT", code[start:i]))
            continue
        if ("0" <= ch <= "9") or (ch == "." and i + 1 < n and "0" <= code[i + 1] <= "9"):
            start = i
            if ch == "0" and i + 1 < n and code[i + 1] in ("x", "X"):
                i += 2
                hex_start = i
                while i < n and code[i] in "0123456789abcdefABCDEF":
                    i += 1
                if i == hex_start:
                    raise ValueError("INVALID_SHADER_SOURCE")
                while i < n and (
                    ("A" <= code[i] <= "Z")
                    or ("a" <= code[i] <= "z")
                    or ("0" <= code[i] <= "9")
                    or code[i] == "_"
                ):
                    i += 1
                tokens.append(("NUM", code[start:i]))
                continue
            saw_dot = ch == "."
            i += 1
            while i < n:
                c = code[i]
                if "0" <= c <= "9":
                    i += 1
                elif c == "." and not saw_dot:
                    saw_dot = True
                    i += 1
                else:
                    break
            if i < n and code[i] in ("e", "E"):
                j = i + 1
                if j < n and code[j] in ("+", "-"):
                    j += 1
                exp_start = j
                while j < n and "0" <= code[j] <= "9":
                    j += 1
                if j > exp_start:
                    i = j
            while i < n and (
                ("A" <= code[i] <= "Z")
                or ("a" <= code[i] <= "z")
                or ("0" <= code[i] <= "9")
                or code[i] == "_"
            ):
                i += 1
            tokens.append(("NUM", code[start:i]))
            continue
        if i + 2 < n and code[i : i + 3] in ("<<=", ">>="):
            tokens.append(("OP", code[i : i + 3]))
            i += 3
            continue
        if i + 1 < n and code[i : i + 2] in _TWO_CHAR_OPS:
            tokens.append(("OP", code[i : i + 2]))
            i += 2
            continue
        if ch in _ONE_CHAR_OPS:
            tokens.append(("OP", ch))
            i += 1
            continue
        raise ValueError("INVALID_SHADER_SOURCE")
    return tokens


def _parse_int_literal(token: str) -> int:
    return int(token, 16) if token.lower().startswith("0x") else int(token, 10)


def _parse_loop_int_literal(tok: tuple[str, str]) -> int:
    kind, text = tok
    if kind != "NUM" or _STRICT_LOOP_INT_RE.fullmatch(text) is None:
        raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
    clean = text.rstrip("uU")
    val = _parse_int_literal(clean)
    if val < 0 or val > _MAX_GLSL_INT_BOUND:
        raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
    return val


def _skip_balanced_parens(tokens: list[tuple[str, str]], open_idx: int, err_code: str) -> int:
    if open_idx >= len(tokens) or tokens[open_idx] != ("OP", "("):
        raise ValueError(err_code)
    depth = 1
    j = open_idx + 1
    n = len(tokens)
    while j < n:
        tok = tokens[j]
        if tok == ("OP", "("):
            depth += 1
        elif tok == ("OP", ")"):
            depth -= 1
            if depth == 0:
                return j
        j += 1
    raise ValueError(err_code)


def _parse_sampler_array_dims(tokens: list[tuple[str, str]], idx: int) -> tuple[int, int]:
    total = 1
    n = len(tokens)
    while idx < n and tokens[idx] == ("OP", "["):
        if idx + 2 >= n or tokens[idx + 2] != ("OP", "]"):
            raise ValueError("SAMPLER_ARRAY_LENGTH_INVALID")
        kind, text = tokens[idx + 1]
        if kind != "NUM" or _STRICT_SAMPLER_INT_RE.fullmatch(text) is None:
            raise ValueError("SAMPLER_ARRAY_LENGTH_INVALID")
        dim = _parse_int_literal(text)
        if dim <= 0:
            raise ValueError("SAMPLER_ARRAY_LENGTH_INVALID")
        total *= dim
        if total > MAX_GLES32_SAMPLERS:
            raise ValueError(f"SAMPLER_LIMIT_EXCEEDED:{total}>{MAX_GLES32_SAMPLERS}")
        idx += 3
    return total, idx


def _parse_for_header_tokens(header: list[tuple[str, str]]) -> tuple[str, int]:
    parts: list[list[tuple[str, str]]] = [[]]
    depth = 0
    for tok in header:
        if tok == ("OP", "("):
            depth += 1
        elif tok == ("OP", ")"):
            depth -= 1
            if depth < 0:
                raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
        elif tok == ("OP", ";") and depth == 0:
            parts.append([])
            continue
        parts[-1].append(tok)
    if depth != 0 or len(parts) != 3:
        raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
    init_t, cond_t, step_t = parts

    # Strict ascending non-negative integer init bound to a single loop variable.
    if len(init_t) == 3 and init_t[0][0] == "IDENT" and init_t[1] == ("OP", "="):
        loop_var = init_t[0][1]
        init_val = _parse_loop_int_literal(init_t[2])
    elif (
        len(init_t) == 4
        and init_t[0][0] == "IDENT"
        and init_t[0][1] in _LOOP_INT_TYPES
        and init_t[1][0] == "IDENT"
        and init_t[2] == ("OP", "=")
    ):
        loop_var = init_t[1][1]
        init_val = _parse_loop_int_literal(init_t[3])
    elif (
        len(init_t) == 5
        and init_t[0][0] == "IDENT"
        and init_t[0][1] in _PREC_QUALIFIERS
        and init_t[1][0] == "IDENT"
        and init_t[1][1] in _LOOP_INT_TYPES
        and init_t[2][0] == "IDENT"
        and init_t[3] == ("OP", "=")
    ):
        loop_var = init_t[2][1]
        init_val = _parse_loop_int_literal(init_t[4])
    else:
        raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")

    # Strict upper-bound condition on the exact same loop variable.
    if len(cond_t) != 3:
        raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
    if cond_t[0] == ("IDENT", loop_var) and cond_t[1] in (("OP", "<"), ("OP", "<=")):
        op = cond_t[1][1]
        limit_val = _parse_loop_int_literal(cond_t[2])
    elif cond_t[2] == ("IDENT", loop_var) and cond_t[1] in (("OP", ">"), ("OP", ">=")):
        op = cond_t[1][1]
        limit_val = _parse_loop_int_literal(cond_t[0])
    else:
        raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")

    # Strict positive monotonic increment step on the exact same loop variable.
    if step_t == [("IDENT", loop_var), ("OP", "++")] or step_t == [("OP", "++"), ("IDENT", loop_var)]:
        delta = 1
    elif len(step_t) == 3 and step_t[0] == ("IDENT", loop_var) and step_t[1] == ("OP", "+="):
        delta = _parse_loop_int_literal(step_t[2])
    elif (
        len(step_t) == 5
        and step_t[0] == ("IDENT", loop_var)
        and step_t[1] == ("OP", "=")
        and step_t[3] == ("OP", "+")
    ):
        if step_t[2] == ("IDENT", loop_var):
            delta = _parse_loop_int_literal(step_t[4])
        elif step_t[4] == ("IDENT", loop_var):
            delta = _parse_loop_int_literal(step_t[2])
        else:
            raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
    else:
        raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")

    if delta <= 0:
        raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
    upper_excl = limit_val + (1 if op in ("<=", ">=") else 0)
    if upper_excl > _MAX_GLSL_INT_BOUND or upper_excl + delta > _MAX_GLSL_INT_BOUND:
        raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
    iters = 0 if upper_excl <= init_val else (upper_excl - init_val + delta - 1) // delta
    if iters > MAX_GLES32_LOOP_ITERS:
        raise ValueError(f"LOOP_BOUND_EXCEEDED:{iters}>{MAX_GLES32_LOOP_ITERS}")
    return loop_var, iters


def _is_wrapped_by_outer_parens(expr: list[tuple[str, str]]) -> bool:
    if len(expr) < 2 or expr[0] != ("OP", "(") or expr[-1] != ("OP", ")"):
        return False
    depth = 0
    for pos, tok in enumerate(expr):
        if tok == ("OP", "("):
            depth += 1
        elif tok == ("OP", ")"):
            depth -= 1
            if depth == 0 and pos < len(expr) - 1:
                return False
    return depth == 0


def _collect_out_param_functions(tokens: list[tuple[str, str]]) -> set[str]:
    out_fns: set[str] = set(_GLSL_OUT_BUILTINS)
    if not any(tok[0] == "IDENT" and tok[1] in ("out", "inout") for tok in tokens):
        return out_fns
    n = len(tokens)
    brace_depth = 0
    i = 0
    while i < n:
        kind, val = tokens[i]
        if kind == "OP" and val == "{":
            brace_depth += 1
            i += 1
            continue
        if kind == "OP" and val == "}":
            brace_depth = max(0, brace_depth - 1)
            i += 1
            continue
        if brace_depth == 0 and kind == "OP" and val == "(" and i > 0 and tokens[i - 1][0] == "IDENT":
            fn_name = tokens[i - 1][1]
            if fn_name in ("for", "if", "while", "switch", "layout"):
                i += 1
                continue
            j = i + 1
            pdepth = 1
            has_out = False
            while j < n and pdepth > 0:
                if tokens[j] == ("OP", "("):
                    pdepth += 1
                elif tokens[j] == ("OP", ")"):
                    pdepth -= 1
                elif pdepth == 1 and tokens[j][0] == "IDENT" and tokens[j][1] in ("out", "inout"):
                    has_out = True
                j += 1
            if has_out and j < n and tokens[j] in (("OP", "{"), ("OP", ";")):
                out_fns.add(fn_name)
            i = j
            continue
        i += 1
    return out_fns


def _is_passed_to_out_function(tokens: list[tuple[str, str]], idx: int, out_fns: set[str]) -> bool:
    depth = 0
    j = idx - 1
    while j >= 0:
        tok = tokens[j]
        if tok == ("OP", ")"):
            depth += 1
        elif tok == ("OP", "("):
            if depth == 0:
                if j > 0 and tokens[j - 1][0] == "IDENT" and tokens[j - 1][1] in out_fns:
                    return True
                return False
            depth -= 1
        elif depth == 0 and tok in (("OP", ";"), ("OP", "{"), ("OP", "}")):
            return False
        j -= 1
    return False


def _is_loop_var_mutated(tokens: list[tuple[str, str]], idx: int, out_fns: set[str]) -> bool:
    n = len(tokens)
    # Check prefix ++/-- (ignoring intervening opening parens).
    j = idx - 1
    while j >= 0 and tokens[j] == ("OP", "("):
        j -= 1
    if j >= 0 and tokens[j] in (("OP", "++"), ("OP", "--")):
        return True
    # Check postfix assignment / ++ / -- (ignoring intervening closing parens).
    k = idx + 1
    while k < n and tokens[k] == ("OP", ")"):
        k += 1
    if k < n and tokens[k][0] == "OP" and tokens[k][1] in _ASSIGN_MUT_OPS:
        return True
    if _is_passed_to_out_function(tokens, idx, out_fns):
        return True
    return False


def _is_unsafe_ggx_minus(tokens: list[tuple[str, str]], idx: int) -> bool:
    n = len(tokens)
    j = idx - 1
    rparens = 0
    while j >= 0 and tokens[j] == ("OP", ")"):
        rparens += 1
        j -= 1
    if j < 0 or tokens[j][0] != "NUM" or _ONE_FLOAT_RE.fullmatch(tokens[j][1]) is None:
        return False
    if rparens > 0 and (j - 1 < 0 or tokens[j - 1] != ("OP", "(")):
        return False

    k = idx + 1
    while k < n and tokens[k] == ("OP", "("):
        k += 1
    if k >= n or tokens[k][0] != "IDENT" or _GGX_VAR_RE.match(tokens[k][1]) is None:
        return False
    var_name = tokens[k][1]
    k += 1
    while k < n and tokens[k] == ("OP", ")"):
        k += 1
    if k >= n or tokens[k] != ("OP", "*"):
        return False
    k += 1
    while k < n and tokens[k] == ("OP", "("):
        k += 1
    return k < n and tokens[k] == ("IDENT", var_name)


def _check_mediump_const_decls(tokens: list[tuple[str, str]], idx: int, default_float_prec: str | None) -> int:
    n = len(tokens)
    j = idx + 1
    prec = default_float_prec
    if j < n and tokens[j][0] == "IDENT" and tokens[j][1] in _PREC_QUALIFIERS:
        prec = tokens[j][1]
        j += 1
    if j >= n or tokens[j] != ("IDENT", "float"):
        return idx + 1
    j += 1
    if prec != "mediump":
        return j
    while j < n:
        if tokens[j][0] != "IDENT":
            raise ValueError("INVALID_SHADER_SOURCE")
        j += 1
        if j < n and tokens[j] == ("OP", "="):
            j += 1
            expr_start = j
            pdepth = 0
            while j < n:
                tok = tokens[j]
                if tok == ("OP", "("):
                    pdepth += 1
                elif tok == ("OP", ")"):
                    pdepth -= 1
                    if pdepth < 0:
                        raise ValueError("INVALID_SHADER_SOURCE")
                elif pdepth == 0 and tok in (("OP", ","), ("OP", ";")):
                    break
                j += 1
            if j >= n or pdepth != 0:
                raise ValueError("INVALID_SHADER_SOURCE")
            expr = tokens[expr_start:j]
            sign = 1.0
            while True:
                if _is_wrapped_by_outer_parens(expr):
                    expr = expr[1:-1]
                    continue
                if len(expr) >= 2 and expr[0] in (("OP", "-"), ("OP", "+")):
                    if expr[0][1] == "-":
                        sign = -sign
                    expr = expr[1:]
                    continue
                break
            if len(expr) == 1 and expr[0][0] == "NUM" and _FLOAT_CONST_NUM_RE.fullmatch(expr[0][1]):
                val = sign * float(expr[0][1].rstrip("fF"))
                if not math.isfinite(val) or abs(val) > MEDIUMP_FP16_MAX:
                    raise ValueError("MEDIUMP_FP16_OVERFLOW")
        if j >= n:
            raise ValueError("INVALID_SHADER_SOURCE")
        if tokens[j] == ("OP", ","):
            j += 1
            continue
        if tokens[j] == ("OP", ";"):
            return j + 1
        raise ValueError("INVALID_SHADER_SOURCE")
    raise ValueError("INVALID_SHADER_SOURCE")


def _audit_glsl_tokens(code: str, tokens: list[tuple[str, str]]) -> int:
    samplers = 0
    brace_depth = 0
    pending_struct_brace = False
    pending_uniform_block = False
    struct_brace_stack: list[tuple[int, bool]] = []
    loop_stack: list[tuple[str, int, str, int]] = []  # (kind, depth, var, product)
    active_loop_vars: dict[str, int] = {}
    prec_stack: list[str | None] = [None]
    out_fns = _collect_out_param_functions(tokens)
    has_mediump = any(tok == ("IDENT", "mediump") for tok in tokens)
    if has_mediump and _FP16_GUARD_TOKEN_RE.search(code) is None:
        raise ValueError("MEDIUMP_FP16_GUARD_MISSING")

    def _pop_stmt_loops(cur_depth: int, next_idx: int) -> None:
        if next_idx < len(tokens) and tokens[next_idx] == ("IDENT", "else"):
            return
        while loop_stack and loop_stack[-1][0] == "stmt" and loop_stack[-1][1] == cur_depth:
            _, _, lvar, _ = loop_stack.pop()
            rem = active_loop_vars[lvar] - 1
            if rem <= 0:
                del active_loop_vars[lvar]
            else:
                active_loop_vars[lvar] = rem

    i = 0
    n = len(tokens)
    while i < n:
        kind, val = tokens[i]

        if struct_brace_stack and kind == "IDENT" and _SAMPLER_TYPE_RE.fullmatch(val) is not None:
            raise ValueError("SAMPLER_STRUCT_FORBIDDEN")

        if kind == "IDENT" and val in active_loop_vars:
            prev_is_dot = i > 0 and tokens[i - 1] == ("OP", ".")
            if not prev_is_dot and _is_loop_var_mutated(tokens, i, out_fns):
                raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")

        if kind == "OP" and val == "{":
            if pending_struct_brace or pending_uniform_block:
                struct_brace_stack.append((brace_depth, pending_uniform_block))
                pending_struct_brace = False
                pending_uniform_block = False
            brace_depth += 1
            prec_stack.append(prec_stack[-1])
            i += 1
            continue

        if kind == "OP" and val == "}":
            if brace_depth <= 0:
                raise ValueError("INVALID_SHADER_SOURCE")
            brace_depth -= 1
            if len(prec_stack) > 1:
                prec_stack.pop()
            if struct_brace_stack and struct_brace_stack[-1][0] == brace_depth:
                _, needs_semi = struct_brace_stack.pop()
                if needs_semi:
                    j = i + 1
                    if j < n and tokens[j][0] == "IDENT":
                        j += 1
                    while j < n and tokens[j] == ("OP", "["):
                        j_end = j + 1
                        while j_end < n and tokens[j_end] != ("OP", "]"):
                            j_end += 1
                        if j_end >= n:
                            raise ValueError("SAMPLER_DECL_INVALID")
                        j = j_end + 1
                    if j >= n or tokens[j] != ("OP", ";"):
                        raise ValueError("SAMPLER_DECL_INVALID")
                    i = j + 1
                    continue
            while loop_stack and loop_stack[-1][0] == "brace" and loop_stack[-1][1] == brace_depth:
                _, _, lvar, _ = loop_stack.pop()
                rem = active_loop_vars[lvar] - 1
                if rem <= 0:
                    del active_loop_vars[lvar]
                else:
                    active_loop_vars[lvar] = rem
            _pop_stmt_loops(brace_depth, i + 1)
            i += 1
            continue

        if kind == "OP" and val == ";":
            _pop_stmt_loops(brace_depth, i + 1)
            i += 1
            continue

        if kind == "IDENT" and val == "struct":
            j = i + 1
            if j < n and tokens[j][0] == "IDENT":
                j += 1
            if j < n and tokens[j] == ("OP", "{"):
                pending_struct_brace = True
            i += 1
            continue

        if kind == "IDENT" and val == "uniform":
            j = i + 1
            while j < n:
                if tokens[j][0] == "IDENT" and tokens[j][1] in _UNIFORM_QUALIFIERS:
                    j += 1
                elif tokens[j] == ("IDENT", "layout"):
                    close_idx = _skip_balanced_parens(tokens, j + 1, "SAMPLER_DECL_INVALID")
                    j = close_idx + 1
                else:
                    break
            if j >= n or tokens[j][0] != "IDENT":
                raise ValueError("SAMPLER_DECL_INVALID")
            type_name = tokens[j][1]
            j += 1
            if j < n and tokens[j] == ("OP", "{"):
                pending_uniform_block = True
                i = j
                continue
            if _SAMPLER_TYPE_RE.fullmatch(type_name) is not None:
                type_mult, j = _parse_sampler_array_dims(tokens, j)
                if j >= n:
                    raise ValueError("SAMPLER_DECL_INVALID")
                while True:
                    if j >= n or tokens[j][0] != "IDENT":
                        raise ValueError("SAMPLER_DECL_INVALID")
                    j += 1
                    decl_mult, j = _parse_sampler_array_dims(tokens, j)
                    samplers += type_mult * decl_mult
                    if samplers > MAX_GLES32_SAMPLERS:
                        raise ValueError(f"SAMPLER_LIMIT_EXCEEDED:{samplers}>{MAX_GLES32_SAMPLERS}")
                    if j >= n:
                        raise ValueError("SAMPLER_DECL_INVALID")
                    if tokens[j] == ("OP", ","):
                        j += 1
                        continue
                    if tokens[j] == ("OP", ";"):
                        i = j + 1
                        break
                    raise ValueError("SAMPLER_DECL_INVALID")
                continue
            # Non-sampler uniform: strictly O(n), reject '(' or '{' and advance past ';'.
            semi = j
            while semi < n and tokens[semi] != ("OP", ";"):
                if tokens[semi] in (("OP", "("), ("OP", "{")):
                    raise ValueError("SAMPLER_DECL_INVALID")
                semi += 1
            if semi >= n:
                raise ValueError("SAMPLER_DECL_INVALID")
            i = semi + 1
            continue

        if kind == "IDENT" and val in ("while", "do"):
            raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")

        if kind == "IDENT" and val == "for":
            if i + 1 >= n or tokens[i + 1] != ("OP", "("):
                raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
            close_idx = _skip_balanced_parens(tokens, i + 1, "LOOP_UNBOUNDED_FORBIDDEN")
            loop_var, iters = _parse_for_header_tokens(tokens[i + 2 : close_idx])
            if loop_var in active_loop_vars:
                raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
            if len(loop_stack) >= _MAX_LOOP_NESTING_DEPTH:
                raise ValueError(f"LOOP_BOUND_EXCEEDED:nesting>{_MAX_LOOP_NESTING_DEPTH}")
            outer_prod = loop_stack[-1][3] if loop_stack else 1
            prod = outer_prod * iters
            if prod > MAX_GLES32_LOOP_ITERS:
                raise ValueError(f"LOOP_BOUND_EXCEEDED:{prod}>{MAX_GLES32_LOOP_ITERS}")
            body_idx = close_idx + 1
            if body_idx >= n:
                raise ValueError("LOOP_UNBOUNDED_FORBIDDEN")
            body_kind = "brace" if tokens[body_idx] == ("OP", "{") else "stmt"
            loop_stack.append((body_kind, brace_depth, loop_var, prod))
            active_loop_vars[loop_var] = active_loop_vars.get(loop_var, 0) + 1
            i = body_idx
            continue

        if has_mediump:
            if (
                kind == "IDENT"
                and val == "precision"
                and i + 3 < n
                and tokens[i + 1][0] == "IDENT"
                and tokens[i + 1][1] in _PREC_QUALIFIERS
                and tokens[i + 2] == ("IDENT", "float")
                and tokens[i + 3] == ("OP", ";")
            ):
                prec_stack[-1] = tokens[i + 1][1]
                i += 4
                continue
            if kind == "IDENT" and val == "const":
                next_i = _check_mediump_const_decls(tokens, i, prec_stack[-1])
                if next_i > i + 1:
                    i = next_i
                    continue
            if kind == "OP" and val == "-" and _is_unsafe_ggx_minus(tokens, i):
                raise ValueError("MEDIUMP_UNSAFE_GGX_DETECTED")

        i += 1

    if struct_brace_stack or brace_depth != 0:
        raise ValueError("INVALID_SHADER_SOURCE")
    return samplers


def _fsync_dir_fd(dfd: int) -> None:
    try:
        os.fsync(dfd)
    except OSError as exc:
        if exc.errno not in (errno.EINVAL, errno.EBADF, errno.EROFS):
            raise


def validate_pbr_gpu_lease(
    op_name: str,
    *,
    host_role: str = "workstation-gpu",
    vram_mib_requested: int = 0,
    prefer_gpusched: bool = False,
    has_campaign_lease: bool = False,
    free_vram_mib: int | None = None,
    approvals_consumed: int = MAX_APPROVALS,
    mid_run_approvals: int = MID_RUN_APPROVALS_ALLOWED,
    post_run_approvals: int = POST_RUN_APPROVALS_ALLOWED,
    gpu_temp_c: float | int | None = None,
) -> dict[str, Any]:
    """Validate PBR op privilege class and shared GPU VRAM headroom."""
    if not isinstance(op_name, str) or _has_control_or_cf(op_name):
        raise PermissionError("PBR_OP_FORBIDDEN:invalid")
    if not isinstance(host_role, str) or not host_role.strip() or _has_control_or_cf(host_role):
        raise ValueError("INVALID_HOST_ROLE")
    _require_bool(prefer_gpusched, "prefer_gpusched")
    _require_bool(has_campaign_lease, "has_campaign_lease")
    if (
        type(approvals_consumed) is not int
        or type(mid_run_approvals) is not int
        or type(post_run_approvals) is not int
    ):
        raise PermissionError("APPROVAL_BUDGET_EXCEEDED")
    if mid_run_approvals != MID_RUN_APPROVALS_ALLOWED:
        raise PermissionError("MID_RUN_APPROVAL_FORBIDDEN")
    if post_run_approvals != POST_RUN_APPROVALS_ALLOWED:
        raise PermissionError("POST_RUN_APPROVAL_FORBIDDEN")
    if approvals_consumed < 0 or approvals_consumed > MAX_APPROVALS:
        raise PermissionError("APPROVAL_BUDGET_EXCEEDED")

    clean_op = op_name.strip()
    clean_role = host_role.strip()
    if clean_op in PHASE0_READONLY_PBR_OPS:
        if prefer_gpusched:
            raise ValueError("PREFER_GPUSCHED_MUST_BE_FALSE")
        _require_strict_int(vram_mib_requested, "vram_mib_requested")
        if vram_mib_requested > MAX_VRAM_BUDGET_MIB:
            raise ValueError(f"VRAM_BUDGET_EXCEEDED:{vram_mib_requested}>{MAX_VRAM_BUDGET_MIB}")
        if free_vram_mib is not None:
            _require_strict_int(free_vram_mib, "free_vram_mib")
        if gpu_temp_c is not None:
            temp = _require_finite_number(gpu_temp_c, "gpu_temp_c")
            if temp < 0.0 or temp >= float(THERMAL_PAUSE_C):
                raise ValueError(f"GPU_THERMAL_GUARD_EXCEEDED:{temp}")
        return {
            "ok": True,
            "op": clean_op,
            "tier": "phase0_readonly",
            "host_role": clean_role,
            "max_approvals": MAX_APPROVALS,
        }
    if clean_op not in LEASED_PBR_BAKE_OPS:
        raise PermissionError(f"PBR_OP_FORBIDDEN:{clean_op}")
    if not has_campaign_lease or approvals_consumed != MAX_APPROVALS:
        raise PermissionError(f"PBR_LEASE_REQUIRED:{clean_op}")
    if prefer_gpusched:
        raise ValueError("PREFER_GPUSCHED_MUST_BE_FALSE")

    req_vram = _require_strict_int(vram_mib_requested, "vram_mib_requested")
    if req_vram > MAX_VRAM_BUDGET_MIB:
        raise ValueError(f"VRAM_BUDGET_EXCEEDED:{req_vram}>{MAX_VRAM_BUDGET_MIB}")
    if free_vram_mib is not None:
        avail = _require_strict_int(free_vram_mib, "free_vram_mib")
        headroom = avail - req_vram
        if headroom < MIN_FREE_VRAM_HEADROOM_MIB:
            raise ValueError(f"VRAM_HEADROOM_INSUFFICIENT:{headroom}<{MIN_FREE_VRAM_HEADROOM_MIB}")
    if gpu_temp_c is not None:
        temp = _require_finite_number(gpu_temp_c, "gpu_temp_c")
        if temp < 0.0 or temp >= float(THERMAL_PAUSE_C):
            raise ValueError(f"GPU_THERMAL_GUARD_EXCEEDED:{temp}")
    return {
        "ok": True,
        "op": clean_op,
        "tier": "leased_bake",
        "host_role": clean_role,
        "vram_mib_requested": req_vram,
        "prefer_gpusched": False,
        "max_approvals": MAX_APPROVALS,
    }


def verify_gles32_shader_static(source: str, *, spdx_license: str = "MIT") -> dict[str, Any]:
    """Static guard for GLES 3.2 shaders: license, remote URL, samplers, loops, mediump safety."""
    lic = _verify_spdx_allowed(spdx_license)
    if not isinstance(source, str) or "\x00" in source:
        raise ValueError("INVALID_SHADER_SOURCE")
    if len(source.encode("utf-8")) > MAX_SHADER_SOURCE_BYTES:
        raise ValueError("SHADER_SOURCE_TOO_LARGE")

    norm_src = _splice_line_continuations(
        _normalize_text(source).replace("\r\n", "\n").replace("\r", "\n")
    )
    for hdr in _SPDX_HEADER_RE.finditer(norm_src):
        candidate = re.sub(r"\*/\s*$", "", hdr.group(1)).strip()
        _verify_spdx_allowed(candidate)
    if _REMOTE_URL_RE.search(norm_src) or _PROTO_REL_URL_RE.search(norm_src.lower()):
        raise ValueError("SHADER_REMOTE_URL_FORBIDDEN")

    code = _strip_glsl_comments(norm_src)
    ver_m = _GLES32_VERSION_RE.match(code)
    if ver_m is None:
        raise ValueError("GLES32_VERSION_HEADER_REQUIRED")
    body = code[ver_m.end():]
    if "#" in body or "\\" in body:
        raise ValueError("GLES32_PREPROCESSOR_FORBIDDEN")

    tokens = _tokenize_glsl(body)
    samplers = _audit_glsl_tokens(body, tokens)

    return {
        "ok": True,
        "spdx_license": lic,
        "samplers": samplers,
        "max_approvals": MAX_APPROVALS,
    }


def safe_write_pbr_artifact(path: str | Path, payload: bytes) -> Path:
    """Atomically write a local PBR artifact strictly with 0600 permissions and O_NOFOLLOW."""
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise TypeError("payload must be bytes-like")
    data = bytes(payload)
    if not isinstance(path, (str, Path)):
        raise ValueError("INVALID_OUTPUT_PATH")
    raw = os.fspath(path)
    if not raw or "\x00" in raw or raw.endswith(("/", "\\")):
        raise ValueError("INVALID_OUTPUT_PATH")
    target = Path(raw)
    raw_parts = raw.split("/")
    if (
        ".." in target.parts
        or ".." in raw_parts
        or (raw_parts and raw_parts[-1] == ".")
        or raw.endswith("\\.")
        or target.name in ("", ".", "..")
    ):
        raise ValueError("INVALID_OUTPUT_PATH")

    parent = target.parent if str(target.parent) else Path(".")
    if (
        os.name == "posix"
        and os.open in os.supports_dir_fd
        and os.rename in os.supports_dir_fd
        and os.unlink in os.supports_dir_fd
        and os.stat in os.supports_dir_fd
        and os.stat in os.supports_follow_symlinks
        and _O_DIRECTORY
        and _O_NOFOLLOW
    ):
        start_dir = "/" if target.is_absolute() else "."
        segments = [p for p in raw_parts if p and p != "."]
        if not segments:
            raise ValueError("INVALID_OUTPUT_PATH")
        dir_parts, leaf = segments[:-1], segments[-1]
        dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
        try:
            dfd = os.open(start_dir, dir_flags)
            try:
                for seg in dir_parts:
                    try:
                        next_fd = os.open(seg, dir_flags, dir_fd=dfd)
                    except OSError as exc:
                        if exc.errno == errno.ENOTDIR:
                            try:
                                if stat.S_ISLNK(os.stat(seg, dir_fd=dfd, follow_symlinks=False).st_mode):
                                    raise PermissionError("SYMLINK_OUTPUT_FORBIDDEN") from exc
                            except FileNotFoundError:
                                pass
                        raise
                    prev_fd = dfd
                    dfd = next_fd
                    os.close(prev_fd)
            except BaseException:
                os.close(dfd)
                raise
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PermissionError("SYMLINK_OUTPUT_FORBIDDEN") from exc
            raise
        tmp_name: str | None = None
        try:
            wfd = -1
            for _ in range(16):
                cand = f".tmp-pbr-{secrets.token_hex(12)}"
                try:
                    wfd = os.open(
                        cand,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                        0o600,
                        dir_fd=dfd,
                    )
                    tmp_name = cand
                    break
                except FileExistsError:
                    continue
            if wfd < 0 or tmp_name is None:
                raise OSError(errno.EEXIST, "Failed to allocate unique temp PBR artifact")
            try:
                if not stat.S_ISREG(os.fstat(wfd).st_mode):
                    raise PermissionError("NON_REGULAR_OUTPUT_FORBIDDEN")
                view = memoryview(data)
                written = 0
                while written < len(view):
                    n = os.write(wfd, view[written:])
                    if n <= 0:
                        raise OSError(errno.EIO, "short write saving PBR artifact")
                    written += n
                os.fchmod(wfd, 0o600)
                os.fsync(wfd)
            finally:
                os.close(wfd)
            try:
                st_leaf = os.stat(leaf, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if stat.S_ISLNK(st_leaf.st_mode):
                    raise PermissionError("SYMLINK_OUTPUT_FORBIDDEN")
                if not stat.S_ISREG(st_leaf.st_mode):
                    raise PermissionError("NON_REGULAR_OUTPUT_FORBIDDEN")
            os.replace(tmp_name, leaf, src_dir_fd=dfd, dst_dir_fd=dfd)
            tmp_name = None
            _fsync_dir_fd(dfd)
        except BaseException:
            if tmp_name is not None:
                try:
                    os.unlink(tmp_name, dir_fd=dfd)
                except OSError:
                    pass
            raise
        finally:
            os.close(dfd)
        return target

    for ancestor in (parent, *parent.parents):
        if is_link_or_junction(ancestor):
            raise PermissionError("SYMLINK_OUTPUT_FORBIDDEN")
    if is_link_or_junction(target):
        raise PermissionError("SYMLINK_OUTPUT_FORBIDDEN")
    try:
        st_existing = target.lstat()
    except FileNotFoundError:
        pass
    else:
        if stat.S_ISLNK(st_existing.st_mode):
            raise PermissionError("SYMLINK_OUTPUT_FORBIDDEN")
        if not stat.S_ISREG(st_existing.st_mode):
            raise PermissionError("NON_REGULAR_OUTPUT_FORBIDDEN")
    if not parent.is_dir():
        raise FileNotFoundError(errno.ENOENT, "Output parent directory does not exist", str(parent))
    atomic_write_regular_file(target, data, mode=0o600)
    return target


def verify_lookdev_policy(cfg: Mapping[str, Any]) -> dict[str, Any]:
    """Verify top-level PBR look-dev safety policy."""
    if not isinstance(cfg, Mapping):
        raise ValueError("INVALID_LOOKDEV_POLICY")

    bloom_hz = _require_finite_number(cfg.get("bloom_pulse_hz", 0.0), "bloom_pulse_hz")
    if bloom_hz < 0.0:
        raise ValueError("INVALID_NUMERIC_POLICY:bloom_pulse_hz")
    if bloom_hz > MAX_WCAG_BLOOM_HZ:
        raise ValueError("WCAG_BLOOM_FLASH_EXCEEDED")

    rough = _require_finite_number(
        cfg.get("min_perceptual_roughness", MIN_MOBILE_ROUGHNESS),
        "min_perceptual_roughness",
    )
    if rough < MIN_MOBILE_ROUGHNESS:
        raise ValueError("MOBILE_ROUGHNESS_BELOW_FP16_CLAMP")
    if rough > 1.0:
        raise ValueError("MOBILE_ROUGHNESS_ABOVE_MAX")

    if "spdx_license" in cfg:
        _verify_spdx_allowed(cfg["spdx_license"])
    if "prefer_gpusched" in cfg:
        if _require_bool(cfg["prefer_gpusched"], "prefer_gpusched"):
            raise ValueError("PREFER_GPUSCHED_MUST_BE_FALSE")
    if "max_planar_reflections" in cfg:
        passes = _require_strict_int(cfg["max_planar_reflections"], "max_planar_reflections")
        if passes > 1:
            raise ValueError("PLANAR_REFLECTION_CAP_EXCEEDED")
    if "mediump_flt_max" in cfg:
        fp16_max = _require_finite_number(cfg["mediump_flt_max"], "mediump_flt_max")
        if fp16_max <= 0.0 or fp16_max > MEDIUMP_FP16_MAX:
            raise ValueError("MEDIUMP_FP16_OVERFLOW")
    if "prevent_div0" in cfg:
        eps = _require_finite_number(cfg["prevent_div0"], "prevent_div0")
        if eps < PREVENT_DIV0 or eps > 1.0:
            raise ValueError("PREVENT_DIV0_BELOW_FLOOR")
    for cs_key in _LINEAR_COLORSPACE_KEYS:
        if cs_key in cfg:
            val = cfg[cs_key]
            if not isinstance(val, str) or _normalize_text(val).strip().lower() not in _LINEAR_COLORSPACES:
                raise ValueError(f"DATA_TEXTURE_COLORSPACE_MUST_BE_LINEAR:{cs_key}")

    raw_role = cfg.get("target_role", "mobile-android")
    if not isinstance(raw_role, str) or not raw_role.strip() or _has_control_or_cf(raw_role):
        raise ValueError("INVALID_TARGET_ROLE")
    return {"ok": True, "max_approvals": MAX_APPROVALS, "target_role": raw_role.strip()}
