# SPDX-License-Identifier: Apache-2.0
"""Fail-closed zero-trust custom artwork upload guard & 5-tier daemon banner.

Invariants:
- APP_VERSION="4.0.3" / versionCode=38 remain untouched elsewhere.
- MAX_APPROVALS = 1, MID_RUN_APPROVALS_ALLOWED = 0, POST_RUN_APPROVALS_ALLOWED = 0.
- Pre-decode pixel ceiling: <= 16,000,000 pixels (16 MP decompression-bomb guard).
- Zero unsafe XML parsers (no xml.etree/minidom/sax/expat/lxml); pure bounded scanner.
- Zero outbound network calls, zero PII, pure stdlib.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import html
import ipaddress
import math
import os
from pathlib import Path
import re
import stat
import struct
import unicodedata
from urllib.parse import urlsplit

try:
    from core.safe_fs import is_link_or_junction, validate_safe_filename
except ModuleNotFoundError:  # pragma: no cover - direct core/ sys.path import
    from safe_fs import is_link_or_junction, validate_safe_filename

MAX_APPROVALS = 1
MID_RUN_APPROVALS_ALLOWED = 0
POST_RUN_APPROVALS_ALLOWED = 0
MAX_PIXELS = 16_000_000
MAX_DIM_PX = math.isqrt(MAX_PIXELS)
MAX_SVG_BYTES = 2 * 1024 * 1024
MAX_RASTER_BYTES = 16 * 1024 * 1024
MAX_SVG_DATA_URI_BYTES = 512 * 1024
MAX_SVG_TAGS = 50_000
MAX_SVG_ATTRS = 200_000
MAX_USE_EXPANSIONS = 256
MAX_URL_LENGTH = 2048

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_BINARY = getattr(os, "O_BINARY", 0)

_ALLOWED_XML_ENTITIES = frozenset({"amp", "lt", "gt", "quot", "apos"})
_BLOCKED_TAGS: dict[str, str] = {
    "script": "script",
    "foreignobject": "foreign_object",
    "iframe": "iframe",
    "frame": "frame",
    "frameset": "frameset",
    "object": "object",
    "embed": "embed",
    "applet": "applet",
    "link": "link",
    "meta": "meta",
    "base": "base",
    "form": "form",
    "input": "input",
    "button": "button",
    "textarea": "textarea",
    "select": "select",
    "handler": "handler",
    "listener": "listener",
    "audio": "audio",
    "video": "video",
    "source": "source",
    "track": "track",
}
_URL_ATTRS = frozenset({"href", "src", "action", "formaction", "poster", "data", "ping"})
_CSS_URL_ATTRS = frozenset({
    "fill",
    "stroke",
    "filter",
    "clip-path",
    "mask",
    "mask-image",
    "marker",
    "marker-start",
    "marker-mid",
    "marker-end",
    "cursor",
    "background",
    "background-image",
})
_SMIL_FORBIDDEN_TARGETS = _URL_ATTRS | _CSS_URL_ATTRS | frozenset({
    "style",
    "attributename",
    "width",
    "height",
    "viewbox",
})
_PNG_VALID_DEPTHS: dict[int, frozenset[int]] = {
    0: frozenset({1, 2, 4, 8, 16}),
    2: frozenset({8, 16}),
    3: frozenset({1, 2, 4, 8}),
    4: frozenset({8, 16}),
    6: frozenset({8, 16}),
}
_UNIT_PX_FACTORS: dict[str, float] = {
    "": 1.0,
    "px": 1.0,
    "in": 96.0,
    "cm": 96.0 / 2.54,
    "mm": 96.0 / 25.4,
    "pt": 96.0 / 72.0,
    "pc": 16.0,
}

_BLOCKED_NETS: tuple[ipaddress._BaseNetwork, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("168.63.129.16/32"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("::/96"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)
_DENIED_EXACT_HOSTS = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata",
    "metadata.google.internal",
    "metadata.goog",
    "host.docker.internal",
    "gateway.docker.internal",
    "host.containers.internal",
    "kubernetes.default.svc",
})
_DENIED_SUFFIXES = (".localhost", ".local", ".internal", ".arpa", ".home.arpa")

_BIDI_CPS = frozenset({
    0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069,
})
_UTF_NON8_BOMS = (b"\x00\x00\xfe\xff", b"\xff\xfe\x00\x00", b"\xff\xfe", b"\xfe\xff")
_TAG_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.:-]*\Z")
_XML_DECL_RE = re.compile(
    r"""^\?xml\s+version\s*=\s*["']1\.[01]["']"""
    r"""(?:\s+encoding\s*=\s*["'][uU][tT][fF]-8["'])?"""
    r"""(?:\s+standalone\s*=\s*["'](?:yes|no)["'])?\s*\Z"""
)
_ENTITY_REF_RE = re.compile(r"&(?:#([0-9]+)|#[xX]([0-9a-fA-F]+)|([A-Za-z_][A-Za-z0-9_.-]*));")
_LOCAL_FRAG_RE = re.compile(r"^#[A-Za-z_][A-Za-z0-9_.:-]*\Z")
_DATA_RASTER_RE = re.compile(r"^data:image/(png|webp);base64,([A-Za-z0-9+/=\s]+)\Z", re.IGNORECASE)
_SVG_LEN_RE = re.compile(
    r"^([+-]?[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)(px|in|cm|mm|pt|pc|%)?\Z",
    re.IGNORECASE,
)
_SVG_VB_SPLIT_RE = re.compile(r"[\s,]+")
_CSS_LINE_CONT_RE = re.compile(r"\\(?:\r\n|[\n\r\f])")
_CSS_HEX_ESC_RE = re.compile(r"\\([0-9a-fA-F]{1,6})(?:\r\n|[\t\n\f\r ])?")
_CSS_SIMPLE_ESC_RE = re.compile(r"\\([^\n\r\f])")
_CSS_URL_HEAD_RE = re.compile(r"\burl\s*\(", re.IGNORECASE)
_CSS_FORBIDDEN_RE = re.compile(
    r"@import\b|expression\s*\(|-moz-binding\s*:|behavior\s*:|javascript\s*:|vbscript\s*:"
    r"|\b(?:image-set|image|src|cross-fade)\s*\(",
    re.IGNORECASE,
)
_CSS_DIM_DECL_RE = re.compile(
    r"(?:^|[;{])\s*(?:min-|max-)?(width|height)\s*:\s*([^;!}]+)",
    re.IGNORECASE,
)
_CSS_KEYWORD_DIMS = frozenset({
    "auto",
    "inherit",
    "initial",
    "unset",
    "revert",
    "none",
    "fit-content",
    "max-content",
    "min-content",
})
_NUMERIC_LABEL_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|[0-9]+)\Z", re.IGNORECASE)
_ANSI_ESC_RE = re.compile(
    r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"
    r"|\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x9b[0-?]*[ -/]*[@-~]"
    r"|\x1b[@-Z\\-_]"
)
_SAFE_FOURCC_RE = re.compile(r"[^A-Za-z0-9_]")


@dataclass(frozen=True)
class UploadVerdict:
    allowed: bool
    media_type: str
    width: int
    height: int
    reason: str


def _coerce_bytes(raw: object) -> bytes | None:
    if isinstance(raw, bytes):
        return raw
    if isinstance(raw, bytearray):
        return bytes(raw)
    return None


def _check_pixel_ceiling(width: int, height: int) -> bool:
    if type(width) is not int or type(height) is not int:
        return False
    if width <= 0 or height <= 0:
        return False
    if width > MAX_PIXELS or height > MAX_PIXELS:
        return False
    return (width * height) <= MAX_PIXELS


def _unescape_bounded(text: str, max_passes: int = 4) -> str:
    cur = text
    for _ in range(max_passes):
        nxt = html.unescape(cur)
        if nxt == cur:
            break
        cur = nxt
    return cur


def _strip_cf_nfkc(text: str) -> str:
    return unicodedata.normalize("NFKC", "".join(ch for ch in text if unicodedata.category(ch) != "Cf"))


def _has_forbidden_ctrl(text: str) -> bool:
    return any(
        ord(ch) <= 0x20
        or 0x7F <= ord(ch) <= 0x9F
        or ord(ch) in _BIDI_CPS
        or unicodedata.category(ch) in ("Cc", "Cf", "Cs", "Zl", "Zp")
        for ch in text
    )


def _strip_css_comments(text: str) -> tuple[bool, str]:
    out: list[str] = []
    i = 0
    n = len(text)
    quote = ""
    while i < n:
        ch = text[i]
        if quote:
            if ch == "\\":
                if i + 1 >= n:
                    return False, ""
                out.append(ch)
                out.append(text[i + 1])
                i += 2
                continue
            if i + 1 < n and ((ch == "/" and text[i + 1] == "*") or (ch == "*" and text[i + 1] == "/")):
                return False, ""
            if ch == quote:
                quote = ""
            elif ch in ("\n", "\r", "\f"):
                return False, ""
            out.append(ch)
            i += 1
            continue
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "\\":
            if i + 1 >= n:
                return False, ""
            out.append(ch)
            out.append(text[i + 1])
            i += 2
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end < 0:
                return False, ""
            i = end + 2
            continue
        if ch == "*" and i + 1 < n and text[i + 1] == "/":
            return False, ""
        out.append(ch)
        i += 1
    if quote:
        return False, ""
    return True, "".join(out)


def _decode_css(raw: str) -> tuple[bool, str]:
    # CSS Syntax L3 §3.3 preprocessing: collapse CRLF/CR to single LF before comment/hex-escape decoding.
    normalized = _strip_cf_nfkc(_unescape_bounded(raw)).replace("\r\n", "\n").replace("\r", "\n")
    ok, text = _strip_css_comments(normalized)
    if not ok:
        return False, ""
    text = _CSS_LINE_CONT_RE.sub("", text)

    def _hex_sub(match: re.Match[str]) -> str:
        cp = int(match.group(1), 16)
        return chr(cp) if 0 < cp <= 0x10FFFF else "\ufffd"

    text = _CSS_HEX_ESC_RE.sub(_hex_sub, text)
    text = _CSS_SIMPLE_ESC_RE.sub(r"\1", text)
    return True, _strip_cf_nfkc(text)


def _check_xml_entities(text: str) -> str | None:
    for match in _ENTITY_REF_RE.finditer(text):
        dec_s, hex_s, name = match.group(1), match.group(2), match.group(3)
        if name is not None:
            if name not in _ALLOWED_XML_ENTITIES:
                return "blocked_custom_entity"
            continue
        try:
            cp = int(dec_s, 10) if dec_s is not None else int(hex_s, 16)
        except ValueError:
            return "blocked_invalid_entity"
        if cp <= 0 or cp > 0x10FFFF or (0xD800 <= cp <= 0xDFFF):
            return "blocked_invalid_entity"
        if (cp < 0x20 and cp not in (0x09, 0x0A, 0x0D)) or cp == 0x7F:
            return "blocked_control_chars"
    return None


def _check_svg_url(raw_val: str) -> str | None:
    decoded = _strip_cf_nfkc(_unescape_bounded(raw_val))
    if any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F or ord(ch) in _BIDI_CPS for ch in decoded):
        return "blocked_ssrf_href"
    val = decoded.strip()
    if not val:
        return "blocked_ssrf_href"
    if _LOCAL_FRAG_RE.fullmatch(val):
        return None
    m_data = _DATA_RASTER_RE.fullmatch(val)
    if m_data is not None:
        subtype = m_data.group(1).lower()
        b64_compact = "".join(m_data.group(2).split())
        if len(b64_compact) > ((MAX_SVG_DATA_URI_BYTES * 4) // 3) + 16:
            return "blocked_data_uri_size"
        try:
            payload = base64.b64decode(b64_compact, validate=True)
        except (binascii.Error, ValueError):
            return "blocked_invalid_data_uri"
        if len(payload) > MAX_SVG_DATA_URI_BYTES:
            return "blocked_data_uri_size"
        verdict = validate_png_upload(payload) if subtype == "png" else validate_webp_upload(payload)
        return None if verdict.allowed else verdict.reason
    return "blocked_ssrf_href"


def _check_css_dims(css: str) -> tuple[str | None, int, int]:
    max_w = 0
    max_h = 0
    for block in css.split("}"):
        bw = 0
        bh = 0
        for m in _CSS_DIM_DECL_RE.finditer(block):
            prop = m.group(1).lower()
            raw_val = m.group(2).strip()
            low_val = raw_val.lower()
            if any(fn in low_val for fn in ("calc(", "min(", "max(", "clamp(")):
                return "invalid_svg_dimensions", 0, 0
            if low_val in _CSS_KEYWORD_DIMS or _SVG_LEN_RE.fullmatch(raw_val) is None:
                continue
            ok_len, px, is_pct = _parse_svg_length_px(raw_val)
            if not ok_len:
                return "invalid_svg_dimensions", 0, 0
            if not is_pct:
                if px > MAX_PIXELS:
                    return "exceeds_16mp_ceiling", 0, 0
                if prop == "width":
                    bw = max(bw, px)
                else:
                    bh = max(bh, px)
        if bw > 0 and bh > 0 and not _check_pixel_ceiling(bw, bh):
            return "exceeds_16mp_ceiling", 0, 0
        if (bw > 0 and bh == 0 and bw > MAX_DIM_PX) or (bh > 0 and bw == 0 and bh > MAX_DIM_PX):
            return "exceeds_16mp_ceiling", 0, 0
        max_w = max(max_w, bw)
        max_h = max(max_h, bh)
    return None, max_w, max_h


def _check_css_text(raw_css: str) -> tuple[str | None, int, int]:
    ok, css = _decode_css(raw_css)
    if not ok:
        return "blocked_css_directive", 0, 0
    if any(ord(ch) < 0x20 and ch not in "\t\n\r" or 0x7F <= ord(ch) <= 0x9F for ch in css):
        return "blocked_control_chars", 0, 0
    if "/*" in css or "*/" in css or _CSS_FORBIDDEN_RE.search(css):
        return "blocked_css_directive", 0, 0
    pos = 0
    n = len(css)
    while pos < n:
        match = _CSS_URL_HEAD_RE.search(css, pos)
        if match is None:
            break
        close_idx = css.find(")", match.end())
        if close_idx < 0:
            return "blocked_ssrf_css_url", 0, 0
        arg = css[match.end() : close_idx].strip()
        if len(arg) >= 2 and arg[0] == arg[-1] and arg[0] in ("'", '"'):
            arg = arg[1:-1].strip()
        if not _LOCAL_FRAG_RE.fullmatch(arg):
            return "blocked_ssrf_css_url", 0, 0
        pos = close_idx + 1
    return _check_css_dims(css)


def _parse_svg_length_px(raw_val: str) -> tuple[bool, int, bool]:
    """Return (valid, px_value, is_percentage). Invalid/NaN/inf/non-positive -> valid=False."""
    val = _strip_cf_nfkc(_unescape_bounded(raw_val)).strip()
    m = _SVG_LEN_RE.fullmatch(val)
    if m is None:
        return False, 0, False
    num_s, unit = m.group(1), (m.group(2) or "").lower()
    try:
        num = float(num_s)
    except (ValueError, OverflowError):
        return False, 0, False
    if not math.isfinite(num) or num <= 0.0:
        return False, 0, False
    if unit == "%":
        return (num <= 100.0), 0, True
    factor = _UNIT_PX_FACTORS.get(unit)
    if factor is None:
        return False, 0, False
    px = num * factor
    if not math.isfinite(px) or px <= 0.0:
        return False, 0, False
    if px > MAX_PIXELS:
        return True, MAX_PIXELS + 1, False
    return True, int(math.ceil(px)), False


def _parse_svg_viewbox(raw_val: str) -> tuple[bool, int, int]:
    val = _strip_cf_nfkc(_unescape_bounded(raw_val)).strip()
    parts = _SVG_VB_SPLIT_RE.split(val)
    if len(parts) != 4:
        return False, 0, 0
    nums: list[float] = []
    for token in parts:
        try:
            num = float(token)
        except (ValueError, OverflowError):
            return False, 0, 0
        if not math.isfinite(num):
            return False, 0, 0
        nums.append(num)
    vb_w, vb_h = nums[2], nums[3]
    if vb_w <= 0.0 or vb_h <= 0.0:
        return False, 0, 0
    w = MAX_PIXELS + 1 if vb_w > MAX_PIXELS else int(math.ceil(vb_w))
    h = MAX_PIXELS + 1 if vb_h > MAX_PIXELS else int(math.ceil(vb_h))
    return True, w, h


def _parse_tag_attrs(body: str) -> tuple[bool, list[tuple[str, str]], str]:
    attrs: list[tuple[str, str]] = []
    i = 0
    n = len(body)
    while i < n:
        while i < n and (body[i].isspace() or body[i] == "/"):
            i += 1
        if i >= n:
            break
        start = i
        while i < n and not body[i].isspace() and body[i] not in "=/>":
            i += 1
        name = body[start:i]
        if not _TAG_NAME_RE.fullmatch(name):
            return False, [], "malformed_attribute"
        while i < n and body[i].isspace():
            i += 1
        val = ""
        if i < n and body[i] == "=":
            i += 1
            while i < n and body[i].isspace():
                i += 1
            if i >= n:
                return False, [], "malformed_attribute"
            if body[i] in ('"', "'"):
                quote = body[i]
                i += 1
                v_start = i
                end_q = body.find(quote, i)
                if end_q < 0:
                    return False, [], "malformed_attribute"
                val = body[v_start:end_q]
                i = end_q + 1
            else:
                v_start = i
                while i < n and not body[i].isspace() and body[i] != ">":
                    i += 1
                val = body[v_start:i]
        attrs.append((name, val))
        if len(attrs) > MAX_SVG_ATTRS:
            return False, [], "svg_too_complex"
    return True, attrs, ""


def _find_tag_end(text: str, start: int) -> int:
    i = start
    n = len(text)
    quote = ""
    while i < n:
        ch = text[i]
        if quote:
            if ch == quote:
                quote = ""
        elif ch in ('"', "'"):
            quote = ch
        elif ch == ">":
            return i
        i += 1
    return -1


def validate_svg_upload(raw_bytes: bytes) -> UploadVerdict:
    """Fail-closed SVG validator against XXE, DTD, XSS, SSRF, and >16MP bombs."""
    data = _coerce_bytes(raw_bytes)
    if data is None:
        return UploadVerdict(False, "image/svg+xml", 0, 0, "invalid_payload_type")
    if len(data) == 0 or len(data) > MAX_SVG_BYTES:
        return UploadVerdict(False, "image/svg+xml", 0, 0, "svg_size_out_of_bounds")
    if any(data.startswith(bom) for bom in _UTF_NON8_BOMS):
        return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_non_utf8_bom")
    if b"\x00" in data:
        return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_null_byte")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return UploadVerdict(False, "image/svg+xml", 0, 0, "invalid_utf8")
    if text.startswith("\ufeff"):
        text = text[1:]
    if any((ord(ch) < 0x20 and ch not in "\t\n\r") or ord(ch) == 0x7F for ch in text):
        return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_control_chars")

    i = 0
    n = len(text)
    seen_root = False
    seen_xml_decl = False
    in_style = False
    style_start = 0
    tag_count = 0
    attr_count = 0
    root_w = 0
    root_h = 0
    elem_stack: list[tuple[str, str | None]] = []
    ids_containing_use: set[str] = set()
    all_uses: list[str] = []

    while i < n:
        lt = text.find("<", i)
        if lt < 0:
            segment = text[i:]
            if in_style:
                return UploadVerdict(False, "image/svg+xml", 0, 0, "malformed_style_tag")
            if seen_root and not elem_stack and segment.strip():
                return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_multiple_roots")
            ent_err = _check_xml_entities(segment)
            if ent_err:
                return UploadVerdict(False, "image/svg+xml", 0, 0, ent_err)
            break
        if not in_style:
            if (not seen_root or not elem_stack) and text[i:lt].strip():
                reason = "blocked_multiple_roots" if seen_root else "blocked_non_svg_root"
                return UploadVerdict(False, "image/svg+xml", 0, 0, reason)
            ent_err = _check_xml_entities(text[i:lt])
            if ent_err:
                return UploadVerdict(False, "image/svg+xml", 0, 0, ent_err)
        if text.startswith("<!--", lt):
            end_c = text.find("-->", lt + 4)
            if end_c < 0:
                return UploadVerdict(False, "image/svg+xml", 0, 0, "malformed_xml_comment")
            comment_body = text[lt + 4 : end_c]
            if "<!" in comment_body or "--" in comment_body:
                return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_comment_smuggling")
            i = end_c + 3
            continue
        if text.startswith("<!", lt):
            head = text[lt : lt + 16].upper()
            if head.startswith("<!DOCTYPE"):
                return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_doctype")
            if head.startswith("<!ENTITY"):
                return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_entity")
            if head.startswith("<!ELEMENT"):
                return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_dtd_element")
            if head.startswith("<!ATTLIST"):
                return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_dtd_attlist")
            if head.startswith("<!NOTATION"):
                return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_dtd_notation")
            if head.startswith("<![CDATA["):
                return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_cdata")
            return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_xml_declaration")
        if text.startswith("<?", lt):
            end_pi = text.find("?>", lt + 2)
            if end_pi < 0 or seen_root or seen_xml_decl:
                return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_processing_instruction")
            pi_body = text[lt + 1 : end_pi]
            if _XML_DECL_RE.fullmatch(pi_body) is None:
                return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_processing_instruction")
            seen_xml_decl = True
            i = end_pi + 2
            continue
        if text.startswith("</", lt):
            gt = text.find(">", lt + 2)
            if gt < 0:
                return UploadVerdict(False, "image/svg+xml", 0, 0, "malformed_tag")
            close_name = text[lt + 2 : gt].strip()
            if not _TAG_NAME_RE.fullmatch(close_name):
                return UploadVerdict(False, "image/svg+xml", 0, 0, "malformed_tag")
            local_close = close_name.rsplit(":", 1)[-1].lower()
            if local_close in _BLOCKED_TAGS:
                return UploadVerdict(False, "image/svg+xml", 0, 0, f"blocked_{_BLOCKED_TAGS[local_close]}")
            if in_style and local_close == "style":
                css_err, _, _ = _check_css_text(text[style_start:lt])
                if css_err:
                    return UploadVerdict(False, "image/svg+xml", 0, 0, css_err)
                in_style = False
            elif in_style:
                return UploadVerdict(False, "image/svg+xml", 0, 0, "malformed_style_tag")
            if not elem_stack or elem_stack[-1][0] != local_close:
                return UploadVerdict(False, "image/svg+xml", 0, 0, "malformed_tag")
            elem_stack.pop()
            i = gt + 1
            continue
        if in_style:
            return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_tag_in_style")

        gt = _find_tag_end(text, lt + 1)
        if gt < 0:
            return UploadVerdict(False, "image/svg+xml", 0, 0, "malformed_tag")
        inner = text[lt + 1 : gt]
        self_closing = inner.rstrip().endswith("/")
        if self_closing:
            inner = inner.rstrip()[:-1]
        p = 0
        while p < len(inner) and not inner[p].isspace() and inner[p] != "/":
            p += 1
        tag_name = inner[:p]
        if not _TAG_NAME_RE.fullmatch(tag_name):
            return UploadVerdict(False, "image/svg+xml", 0, 0, "malformed_tag")
        local_tag = tag_name.rsplit(":", 1)[-1].lower()
        if not seen_root:
            if local_tag != "svg":
                return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_non_svg_root")
            seen_root = True
        elif not elem_stack:
            return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_multiple_roots")
        tag_count += 1
        if tag_count > MAX_SVG_TAGS:
            return UploadVerdict(False, "image/svg+xml", 0, 0, "svg_too_complex")
        if local_tag in _BLOCKED_TAGS:
            return UploadVerdict(False, "image/svg+xml", 0, 0, f"blocked_{_BLOCKED_TAGS[local_tag]}")

        ok_attrs, attrs, attr_err = _parse_tag_attrs(inner[p:])
        if not ok_attrs:
            return UploadVerdict(False, "image/svg+xml", 0, 0, attr_err)
        attr_count += len(attrs)
        if attr_count > MAX_SVG_ATTRS:
            return UploadVerdict(False, "image/svg+xml", 0, 0, "svg_too_complex")

        tag_w = 0
        tag_h = 0
        vb_w = 0
        vb_h = 0
        attr_map: dict[str, str] = {}
        for a_name, a_val in attrs:
            ent_err = _check_xml_entities(a_val)
            if ent_err:
                return UploadVerdict(False, "image/svg+xml", 0, 0, ent_err)
            local_attr = a_name.rsplit(":", 1)[-1].lower()
            if local_attr in attr_map:
                return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_duplicate_attribute")
            attr_map[local_attr] = a_val
            if local_attr.startswith("on") and len(local_attr) > 2:
                return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_event_handler")
            if local_attr in _URL_ATTRS:
                url_err = _check_svg_url(a_val)
                if url_err:
                    return UploadVerdict(False, "image/svg+xml", 0, 0, url_err)
            elif local_attr == "style":
                css_err, css_w, css_h = _check_css_text(a_val)
                if css_err:
                    return UploadVerdict(False, "image/svg+xml", 0, 0, css_err)
                if local_tag in ("svg", "image", "feimage"):
                    tag_w = max(tag_w, css_w)
                    tag_h = max(tag_h, css_h)
            elif local_attr in _CSS_URL_ATTRS:
                css_err, _, _ = _check_css_text(a_val)
                if css_err:
                    return UploadVerdict(False, "image/svg+xml", 0, 0, css_err)

            if local_tag in ("svg", "image", "feimage"):
                if local_attr in ("width", "height"):
                    ok_len, px, is_pct = _parse_svg_length_px(a_val)
                    if not ok_len:
                        return UploadVerdict(False, "image/svg+xml", 0, 0, "invalid_svg_dimensions")
                    if not is_pct:
                        if px > MAX_PIXELS:
                            return UploadVerdict(False, "image/svg+xml", px, tag_h, "exceeds_16mp_ceiling")
                        if local_attr == "width":
                            tag_w = max(tag_w, px)
                        else:
                            tag_h = max(tag_h, px)
                elif local_attr == "viewbox":
                    ok_vb, cw, ch = _parse_svg_viewbox(a_val)
                    if not ok_vb:
                        return UploadVerdict(False, "image/svg+xml", 0, 0, "invalid_svg_dimensions")
                    if not _check_pixel_ceiling(cw, ch):
                        return UploadVerdict(False, "image/svg+xml", cw, ch, "exceeds_16mp_ceiling")
                    vb_w, vb_h = cw, ch

        if "attributename" in attr_map:
            target = _strip_cf_nfkc(_unescape_bounded(attr_map["attributename"])).strip().lower()
            target_local = target.rsplit(":", 1)[-1]
            if target_local in _SMIL_FORBIDDEN_TARGETS or (target_local.startswith("on") and len(target_local) > 2):
                return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_smil_target")

        elem_id: str | None = None
        if "id" in attr_map:
            raw_id = _strip_cf_nfkc(_unescape_bounded(attr_map["id"])).strip()
            if raw_id:
                elem_id = raw_id
        if local_tag == "use":
            dec_href = _strip_cf_nfkc(_unescape_bounded(attr_map.get("href", ""))).strip()
            target_id = dec_href[1:] if dec_href.startswith("#") else dec_href
            if elem_id is not None:
                ids_containing_use.add(elem_id)
            for _, anc_id in elem_stack:
                if anc_id is not None:
                    ids_containing_use.add(anc_id)
            all_uses.append(target_id)
            if len(all_uses) > MAX_USE_EXPANSIONS:
                return UploadVerdict(False, "image/svg+xml", 0, 0, "svg_too_complex")

        if tag_w > 0 and tag_h > 0 and not _check_pixel_ceiling(tag_w, tag_h):
            return UploadVerdict(False, "image/svg+xml", tag_w, tag_h, "exceeds_16mp_ceiling")
        if (tag_w > 0 and tag_h == 0 and tag_w > MAX_DIM_PX) or (tag_h > 0 and tag_w == 0 and tag_h > MAX_DIM_PX):
            return UploadVerdict(False, "image/svg+xml", tag_w, tag_h, "exceeds_16mp_ceiling")
        if vb_w > 0 and vb_h > 0:
            if tag_w > 0 and tag_h == 0:
                est_h = int(math.ceil(tag_w * vb_h / vb_w))
                if not _check_pixel_ceiling(tag_w, est_h):
                    return UploadVerdict(False, "image/svg+xml", tag_w, est_h, "exceeds_16mp_ceiling")
            elif tag_h > 0 and tag_w == 0:
                est_w = int(math.ceil(tag_h * vb_w / vb_h))
                if not _check_pixel_ceiling(est_w, tag_h):
                    return UploadVerdict(False, "image/svg+xml", est_w, tag_h, "exceeds_16mp_ceiling")
        if local_tag == "svg" and root_w == 0 and root_h == 0:
            if tag_w > 0 and tag_h > 0:
                root_w, root_h = tag_w, tag_h
            elif vb_w > 0 and vb_h > 0:
                root_w, root_h = vb_w, vb_h

        if not self_closing:
            elem_stack.append((local_tag, elem_id))
            if local_tag == "style":
                in_style = True
                style_start = gt + 1
        i = gt + 1

    if not seen_root:
        return UploadVerdict(False, "image/svg+xml", 0, 0, "missing_svg_root")
    if in_style:
        return UploadVerdict(False, "image/svg+xml", 0, 0, "malformed_style_tag")
    if elem_stack:
        return UploadVerdict(False, "image/svg+xml", 0, 0, "malformed_tag")
    if any(target_id in ids_containing_use for target_id in all_uses):
        return UploadVerdict(False, "image/svg+xml", 0, 0, "blocked_nested_use")
    return UploadVerdict(True, "image/svg+xml", root_w, root_h, "ok")


def validate_png_upload(raw_bytes: bytes) -> UploadVerdict:
    """Pre-decode PNG IHDR parser enforcing <= 16 MP pixel ceiling and byte cap."""
    data = _coerce_bytes(raw_bytes)
    if data is None:
        return UploadVerdict(False, "image/png", 0, 0, "invalid_payload_type")
    if len(data) > MAX_RASTER_BYTES:
        return UploadVerdict(False, "image/png", 0, 0, "png_size_out_of_bounds")
    if len(data) < 33 or data[:8] != b"\x89PNG\r\n\x1a\n":
        return UploadVerdict(False, "image/png", 0, 0, "invalid_png_signature")
    ihdr_len = struct.unpack(">I", data[8:12])[0]
    if ihdr_len != 13 or data[12:16] != b"IHDR":
        return UploadVerdict(False, "image/png", 0, 0, "missing_ihdr")
    width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack(">IIBBBBB", data[16:29])
    if bit_depth not in _PNG_VALID_DEPTHS.get(color_type, frozenset()) or comp != 0 or filt != 0 or interlace not in (0, 1):
        return UploadVerdict(False, "image/png", width, height, "invalid_png_ihdr")
    if width <= 0 or height <= 0:
        return UploadVerdict(False, "image/png", width, height, "invalid_png_dimensions")
    if not _check_pixel_ceiling(width, height):
        return UploadVerdict(False, "image/png", width, height, "exceeds_16mp_ceiling")
    return UploadVerdict(True, "image/png", width, height, "ok")


def _validate_webp_chunks(
    data: bytes,
    start: int,
    end: int,
    canvas_w: int,
    canvas_h: int,
    *,
    allow_anmf: bool,
) -> UploadVerdict | None:
    offset = start
    while offset < end:
        if offset + 8 > end:
            return UploadVerdict(False, "image/webp", 0, 0, "invalid_webp_chunk")
        ck_id = data[offset : offset + 4]
        ck_size = struct.unpack("<I", data[offset + 4 : offset + 8])[0]
        p_start = offset + 8
        p_end = p_start + ck_size
        padded_end = p_end + (ck_size & 1)
        if padded_end > end:
            return UploadVerdict(False, "image/webp", 0, 0, "invalid_webp_chunk")
        if ck_id == b"VP8X":
            return UploadVerdict(False, "image/webp", 0, 0, "invalid_webp_chunk")
        if ck_id == b"VP8 ":
            if ck_size < 10 or (data[p_start] & 1) != 0 or data[p_start + 3 : p_start + 6] != b"\x9d\x01\x2a":
                return UploadVerdict(False, "image/webp", 0, 0, "invalid_webp_chunk")
            cw = struct.unpack("<H", data[p_start + 6 : p_start + 8])[0] & 0x3FFF
            ch = struct.unpack("<H", data[p_start + 8 : p_start + 10])[0] & 0x3FFF
            if not _check_pixel_ceiling(cw, ch):
                return UploadVerdict(False, "image/webp", cw, ch, "exceeds_16mp_ceiling")
            if cw > canvas_w or ch > canvas_h:
                return UploadVerdict(False, "image/webp", cw, ch, "invalid_webp_dimensions")
        elif ck_id == b"VP8L":
            if ck_size < 5 or data[p_start] != 0x2F:
                return UploadVerdict(False, "image/webp", 0, 0, "invalid_webp_chunk")
            bits = struct.unpack("<I", data[p_start + 1 : p_start + 5])[0]
            cw = (bits & 0x3FFF) + 1
            ch = ((bits >> 14) & 0x3FFF) + 1
            if ((bits >> 29) & 0x7) != 0:
                return UploadVerdict(False, "image/webp", 0, 0, "invalid_webp_chunk")
            if not _check_pixel_ceiling(cw, ch):
                return UploadVerdict(False, "image/webp", cw, ch, "exceeds_16mp_ceiling")
            if cw > canvas_w or ch > canvas_h:
                return UploadVerdict(False, "image/webp", cw, ch, "invalid_webp_dimensions")
        elif ck_id == b"ANMF":
            if not allow_anmf or ck_size < 16:
                return UploadVerdict(False, "image/webp", 0, 0, "invalid_webp_chunk")
            fw = int.from_bytes(data[p_start + 6 : p_start + 9], "little") + 1
            fh = int.from_bytes(data[p_start + 9 : p_start + 12], "little") + 1
            if not _check_pixel_ceiling(fw, fh):
                return UploadVerdict(False, "image/webp", fw, fh, "exceeds_16mp_ceiling")
            if fw > canvas_w or fh > canvas_h:
                return UploadVerdict(False, "image/webp", fw, fh, "invalid_webp_dimensions")
            sub_err = _validate_webp_chunks(data, p_start + 16, p_end, fw, fh, allow_anmf=False)
            if sub_err is not None:
                return sub_err
        offset = padded_end
    return None


def validate_webp_upload(raw_bytes: bytes) -> UploadVerdict:
    """Pre-decode WebP RIFF VP8X header parser enforcing <= 16 MP pixel ceiling and byte cap."""
    data = _coerce_bytes(raw_bytes)
    if data is None:
        return UploadVerdict(False, "image/webp", 0, 0, "invalid_payload_type")
    if len(data) > MAX_RASTER_BYTES:
        return UploadVerdict(False, "image/webp", 0, 0, "webp_size_out_of_bounds")
    if len(data) < 30 or data[:4] != b"RIFF" or data[8:12] != b"WEBP":
        return UploadVerdict(False, "image/webp", 0, 0, "invalid_webp_signature")
    riff_size = struct.unpack("<I", data[4:8])[0]
    if riff_size + 8 != len(data):
        return UploadVerdict(False, "image/webp", 0, 0, "invalid_webp_size")
    fourcc = data[12:16]
    if fourcc == b"VP8X":
        chunk_size = struct.unpack("<I", data[16:20])[0]
        if chunk_size != 10 or (data[20] & 0xC1) != 0 or data[21:24] != b"\x00\x00\x00":
            return UploadVerdict(False, "image/webp", 0, 0, "invalid_webp_vp8x")
        width = int.from_bytes(data[24:27], "little") + 1
        height = int.from_bytes(data[27:30], "little") + 1
        if not _check_pixel_ceiling(width, height):
            return UploadVerdict(False, "image/webp", width, height, "exceeds_16mp_ceiling")
        chunk_err = _validate_webp_chunks(data, 30, len(data), width, height, allow_anmf=True)
        if chunk_err is not None:
            return chunk_err
        return UploadVerdict(True, "image/webp", width, height, "ok")
    safe_fourcc = _SAFE_FOURCC_RE.sub("_", fourcc.decode("ascii", "replace"))[:8]
    return UploadVerdict(False, "image/webp", 0, 0, f"unsupported_webp_chunk_{safe_fourcc}")


def sniff_artwork_media_type(raw_bytes: bytes) -> str | None:
    """Detect PNG, WebP, or SVG strictly from magic bytes (never from filenames)."""
    data = _coerce_bytes(raw_bytes)
    if not data:
        return None
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    head = data[:512]
    if head.startswith(b"\xef\xbb\xbf"):
        head = head[3:]
    stripped = head.lstrip(b" \t\r\n").lower()
    if stripped.startswith((b"<svg", b"<?xml", b"<!--")):
        return "image/svg+xml"
    return None


def validate_upload_bytes(
    raw_bytes: bytes,
    *,
    expected_media_type: str | None = None,
) -> UploadVerdict:
    """Sniff magic bytes and dispatch to the matching fail-closed validator."""
    data = _coerce_bytes(raw_bytes)
    if data is None:
        return UploadVerdict(False, "application/octet-stream", 0, 0, "invalid_payload_type")
    sniffed = sniff_artwork_media_type(data)
    if sniffed is None:
        return UploadVerdict(False, "application/octet-stream", 0, 0, "unsupported_or_unknown_magic")
    if expected_media_type is not None:
        if not isinstance(expected_media_type, str):
            return UploadVerdict(False, sniffed, 0, 0, "invalid_expected_media_type")
        norm_expected = expected_media_type.split(";", 1)[0].strip().lower()
        if norm_expected != sniffed:
            return UploadVerdict(False, sniffed, 0, 0, "media_type_mismatch")
    if sniffed == "image/png":
        return validate_png_upload(data)
    if sniffed == "image/webp":
        return validate_webp_upload(data)
    return validate_svg_upload(data)


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None and _is_blocked_ip(ip_obj.ipv4_mapped):
            return True
        if ip_obj.sixtofour is not None and _is_blocked_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None:
            server_ip, client_ip = ip_obj.teredo
            if _is_blocked_ip(server_ip) or _is_blocked_ip(client_ip):
                return True
    if any(ip_obj in net for net in _BLOCKED_NETS if ip_obj.version == net.version):
        return True
    return (
        ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def _parse_strict_global_ip(ip_text: object) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if (
        not isinstance(ip_text, str)
        or not ip_text
        or ip_text != ip_text.strip()
        or "%" in ip_text
        or _has_forbidden_ctrl(ip_text)
    ):
        return None
    try:
        ip_obj = ipaddress.ip_address(ip_text)
    except ValueError:
        return None
    return None if _is_blocked_ip(ip_obj) else ip_obj


def _check_https_url_ssrf(url: object) -> tuple[str | None, ipaddress.IPv4Address | ipaddress.IPv6Address | None]:
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        return "blocked_invalid_url", None
    if url != url.strip() or "\\" in url or _has_forbidden_ctrl(url):
        return "blocked_control_url", None
    if unicodedata.normalize("NFKC", url) != url:
        return "blocked_non_nfkc_url", None
    try:
        parsed = urlsplit(url)
    except ValueError:
        return "blocked_invalid_url", None
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        return "blocked_url_scheme", None
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc or "%" in parsed.netloc:
        return "blocked_url_authority", None
    netloc = parsed.netloc
    if netloc.startswith("["):
        end_br = netloc.find("]")
        if end_br == -1:
            return "blocked_invalid_url", None
        rest = netloc[end_br + 1 :]
        if rest and rest != ":443":
            return "blocked_url_port", None
    elif ":" in netloc:
        host_part, raw_port = netloc.rsplit(":", 1)
        if not host_part or ":" in host_part or raw_port != "443":
            return "blocked_url_port", None
    raw_host = parsed.hostname or ""
    if not raw_host or raw_host.startswith(".") or ".." in raw_host or raw_host.endswith("."):
        return "blocked_host", None
    if _has_forbidden_ctrl(raw_host):
        return "blocked_control_url", None
    try:
        host = unicodedata.normalize("NFKC", raw_host).encode("idna").decode("ascii").lower()
    except UnicodeError:
        return "blocked_host", None
    if _has_forbidden_ctrl(host):
        return "blocked_control_url", None
    if not host or host.endswith(".") or host in _DENIED_EXACT_HOSTS or any(host.endswith(s) for s in _DENIED_SUFFIXES):
        return "blocked_host", None
    if ":" not in host:
        labels = host.split(".")
        if labels and all(_NUMERIC_LABEL_RE.fullmatch(lbl) for lbl in labels):
            try:
                if str(ipaddress.IPv4Address(host)) != host:
                    return "blocked_non_canonical_ip", None
            except ValueError:
                return "blocked_non_canonical_ip", None
    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        return None, None
    if _is_blocked_ip(ip_obj):
        return "blocked_private_or_metadata_ip", None
    return None, ip_obj


def validate_remote_artwork_url(
    url: str,
    *,
    resolved_ip: str | None = None,
    connect_ip: str | None = None,
    redirect_chain: tuple[str, ...] | list[str] = (),
    max_redirects: int = 0,
) -> UploadVerdict:
    """Fail-closed HTTPS SSRF, redirect, private/metadata IP, and DNS-rebinding validator.

    Network callers MUST pass ``resolved_ip`` and ``connect_ip`` to enforce DNS pinning.
    """
    if type(max_redirects) is not int or max_redirects < 0:
        return UploadVerdict(False, "text/uri-list", 0, 0, "invalid_redirect_limit")
    if isinstance(redirect_chain, (str, bytes, bytearray)) or not isinstance(redirect_chain, (tuple, list)):
        return UploadVerdict(False, "text/uri-list", 0, 0, "invalid_redirect_chain")
    if len(redirect_chain) > max_redirects:
        return UploadVerdict(False, "text/uri-list", 0, 0, "blocked_redirect_limit")
    target_ip: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    for candidate in (url, *redirect_chain):
        err, host_ip = _check_https_url_ssrf(candidate)
        if err is not None:
            return UploadVerdict(False, "text/uri-list", 0, 0, err)
        target_ip = host_ip
    if connect_ip is not None and resolved_ip is None:
        return UploadVerdict(False, "text/uri-list", 0, 0, "blocked_unpinned_connect_ip")
    if resolved_ip is not None and connect_ip is None:
        return UploadVerdict(False, "text/uri-list", 0, 0, "blocked_unpinned_resolved_ip")
    if resolved_ip is not None and connect_ip is not None:
        pinned = _parse_strict_global_ip(resolved_ip)
        if pinned is None:
            return UploadVerdict(False, "text/uri-list", 0, 0, "blocked_resolved_ip")
        actual = _parse_strict_global_ip(connect_ip)
        if actual is None:
            return UploadVerdict(False, "text/uri-list", 0, 0, "blocked_connect_ip")
        if actual != pinned:
            return UploadVerdict(False, "text/uri-list", 0, 0, "blocked_dns_rebinding")
        if target_ip is not None and target_ip != pinned:
            return UploadVerdict(False, "text/uri-list", 0, 0, "blocked_ip_literal_mismatch")
    return UploadVerdict(True, "text/uri-list", 0, 0, "ok")


def _read_confined_regular_bytes(root_dir: Path, raw_path: Path, max_bytes: int) -> tuple[bytes | None, str]:
    root_str = os.fspath(root_dir)
    cand_str = os.fspath(raw_path)
    if not root_str or not cand_str or "\x00" in root_str or "\x00" in cand_str:
        return None, "blocked_path_escape"
    if ".." in raw_path.parts:
        return None, "blocked_path_escape"
    real_root = Path(os.path.realpath(root_dir))
    if not real_root.is_dir():
        return None, "blocked_path_escape"
    if raw_path.is_absolute():
        rel: Path | None = None
        for prefix in (real_root, root_dir):
            try:
                rel = raw_path.relative_to(prefix)
                break
            except ValueError:
                continue
        if rel is None:
            for ancestor in raw_path.parents:
                if Path(os.path.realpath(ancestor)) == real_root:
                    rel = raw_path.relative_to(ancestor)
                    break
        if rel is None:
            return None, "blocked_path_escape"
    else:
        if raw_path.drive or raw_path.root or raw_path.anchor or cand_str.startswith(("/", "\\")):
            return None, "blocked_path_escape"
        rel = raw_path
    parts = rel.parts
    if not parts:
        return None, "blocked_path_escape"
    for seg in parts:
        try:
            validate_safe_filename(seg)
        except ValueError:
            return None, "blocked_path_escape"

    supports_dirfd = (
        os.name == "posix"
        and os.open in os.supports_dir_fd
        and _O_DIRECTORY != 0
        and _O_NOFOLLOW != 0
    )
    file_fd = -1
    if supports_dirfd:
        dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
        try:
            cur_fd = os.open(str(real_root), dir_flags)
        except OSError:
            return None, "blocked_symlink_or_open"
        try:
            for seg in parts[:-1]:
                try:
                    next_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
                except OSError:
                    return None, "blocked_symlink_or_open"
                prev_fd = cur_fd
                cur_fd = next_fd
                os.close(prev_fd)
            try:
                file_fd = os.open(parts[-1], os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC | _O_BINARY, dir_fd=cur_fd)
            except OSError:
                return None, "blocked_symlink_or_open"
        finally:
            os.close(cur_fd)
    else:
        cur = real_root
        for seg in parts:
            cur = cur / seg
            if is_link_or_junction(cur):
                return None, "blocked_symlink_or_open"
        resolved_parent = Path(os.path.realpath(cur.parent))
        if resolved_parent != real_root and real_root not in resolved_parent.parents:
            return None, "blocked_path_escape"
        try:
            file_fd = os.open(str(cur), os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC | _O_BINARY)
        except OSError:
            return None, "blocked_symlink_or_open"

    try:
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "blocked_non_regular_file"
        if st.st_size <= 0 or st.st_size > max_bytes:
            return None, "file_size_out_of_bounds"
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            try:
                buf = os.read(file_fd, min(65536, limit - total))
            except BlockingIOError:
                return None, "blocked_non_regular_file"
            if not buf:
                break
            chunks.append(buf)
            total += len(buf)
        if total <= 0 or total > max_bytes:
            return None, "file_size_out_of_bounds"
        return b"".join(chunks), "ok"
    finally:
        os.close(file_fd)


def validate_upload_file(
    root_dir: str | Path,
    raw_path: str | Path,
    *,
    max_bytes: int = MAX_RASTER_BYTES,
    expected_media_type: str | None = None,
) -> UploadVerdict:
    """Read an artwork file under root-confined O_NOFOLLOW traversal and validate contents."""
    if type(max_bytes) is not int or max_bytes <= 0 or max_bytes > MAX_RASTER_BYTES:
        return UploadVerdict(False, "application/octet-stream", 0, 0, "invalid_max_bytes")
    if not isinstance(root_dir, (str, Path)) or not isinstance(raw_path, (str, Path)):
        return UploadVerdict(False, "application/octet-stream", 0, 0, "invalid_path_type")
    if not str(root_dir).strip() or not str(raw_path).strip():
        return UploadVerdict(False, "application/octet-stream", 0, 0, "blocked_path_escape")
    data, err = _read_confined_regular_bytes(Path(root_dir), Path(raw_path), max_bytes)
    if data is None:
        return UploadVerdict(False, "application/octet-stream", 0, 0, err)
    return validate_upload_bytes(data, expected_media_type=expected_media_type)


def sanitize_banner_text(text: str, *, max_len: int = 64) -> str:
    """NFKC-normalize and strip ANSI escapes, C0/C1/Cf/Cs/bidi controls, and newlines."""
    if not isinstance(text, str):
        raise ValueError("banner text must be a str")
    if type(max_len) is not int or max_len <= 0:
        raise ValueError("max_len must be a positive int")
    cleaned = _strip_cf_nfkc(text)
    cleaned = _ANSI_ESC_RE.sub("", cleaned)
    cleaned = "".join(
        " "
        if ch in "\t\r\n\u2028\u2029"
        else (
            ch
            if unicodedata.category(ch) not in ("Cc", "Cf", "Cs", "Zl", "Zp") and ord(ch) not in _BIDI_CPS
            else ""
        )
        for ch in cleaned
    )
    cleaned = " ".join(cleaned.split())
    return cleaned[:max_len]


def render_daemon_banner(
    columns: int = 80,
    stdout_is_tty: bool = True,
    screen_reader: bool = False,
    no_color: bool = False,
    *,
    label: str = "Chaos Control",
) -> str:
    """Render 5-tier adaptive Chaos Control daemon Caliber v2.1 banner."""
    if type(columns) is not int:
        raise ValueError("columns must be a strict int (bool/float/NaN/inf rejected)")
    if (
        type(stdout_is_tty) is not bool
        or type(screen_reader) is not bool
        or type(no_color) is not bool
    ):
        raise ValueError("banner flags must be strict bool")
    safe_label = sanitize_banner_text(label, max_len=40) or "Chaos Control"
    if screen_reader or no_color or not stdout_is_tty or columns < 24:
        return f"[{safe_label}] Caliber v2.1 | tier=5 | semantic-header"
    max_w = columns - 1
    if columns < 36:
        return "CC | Caliber | tier=4"[:max_w]
    tier = 1 if columns >= 88 else (2 if columns >= 54 else 3)
    if tier == 3:
        header = f"{safe_label} | tier=3"[:max_w]
    else:
        header = f"{safe_label} | Caliber v2.1 | tier={tier}"[:max_w]
    rule = "-" * min(len(header), max_w)
    if tier == 1:
        return f"\x1b[96m[CC]\x1b[0m  \x1b[91m{header}\x1b[0m\n      \x1b[96m{rule}\x1b[0m"
    return f"{header}\n{rule}"
