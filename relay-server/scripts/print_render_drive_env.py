#!/usr/bin/env python3
"""
print_render_drive_env.py - Extract Google Drive OAuth2 credentials from local rclone.conf
for ChaosControl Relay (Render -> Environment -> "Add from .env").

Runs 100% locally on your Linux workstation using Python's standard library; makes zero
network requests and writes zero files.
"""

from __future__ import annotations

import argparse
import configparser
import errno
import io
import json
import os
import stat
import sys
from pathlib import Path

DEFAULT_QUEUE_FOLDER_ID = "REPLACE_WITH_GDRIVE_QUEUE_FOLDER_ID"
DEFAULT_RESULTS_FOLDER_ID = "REPLACE_WITH_GDRIVE_RESULTS_FOLDER_ID"
MAX_RCLONE_CONFIG_BYTES = 1_048_576

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_NON_REGULAR_OPEN_ERRNOS = frozenset(
    e
    for e in (
        getattr(errno, "ELOOP", None),
        getattr(errno, "ENXIO", None),
        getattr(errno, "ENOTDIR", None),
        getattr(errno, "EISDIR", None),
        getattr(errno, "EMLINK", None),
    )
    if e is not None
)


def _read_regular_text(path: Path, *, limit: int = MAX_RCLONE_CONFIG_BYTES) -> str:
    open_flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(path, open_flags)
    except FileNotFoundError:
        raise FileNotFoundError(f"rclone config file not found: {path}") from None
    except OSError as exc:
        if exc.errno in _NON_REGULAR_OPEN_ERRNOS:
            raise ValueError(f"Refusing non-regular rclone config path: {path}") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing non-regular rclone config path: {path}")
        if st.st_size > limit:
            raise ValueError(f"rclone config exceeds maximum size ({limit} bytes): {path}")
        chunks: list[bytes] = []
        total = 0
        target_read = limit + 1
        while total < target_read:
            try:
                chunk = os.read(fd, min(65536, target_read - total))
            except BlockingIOError as exc:
                raise ValueError(f"Refusing blocking rclone config path: {path}") from exc
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > limit:
                raise ValueError(f"rclone config exceeds maximum size ({limit} bytes): {path}")
    finally:
        os.close(fd)
    try:
        return b"".join(chunks).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"rclone config is not valid UTF-8: {path}") from exc


def extract_drive_env_from_rclone(
    config_path: Path,
    remote_name: str | None = None,
    queue_folder_id: str = DEFAULT_QUEUE_FOLDER_ID,
    results_folder_id: str = DEFAULT_RESULTS_FOLDER_ID,
) -> tuple[str, dict[str, str]]:
    raw_text = _read_regular_text(config_path)
    parser = configparser.RawConfigParser()
    parser.read_file(io.StringIO(raw_text))

    drive_sections = [
        sec for sec in parser.sections()
        if parser.get(sec, "type", fallback="").strip().lower() == "drive"
    ]
    if not drive_sections:
        raise ValueError(f"No [remote] with 'type = drive' found in {config_path}")

    chosen: str | None = None
    if remote_name:
        target = remote_name.rstrip(":")
        if target not in parser.sections():
            raise ValueError(
                f"Remote '{target}' not found in {config_path}. "
                f"Available Drive remotes: {', '.join(drive_sections)}"
            )
        if target not in drive_sections:
            raise ValueError(
                f"Remote '{target}' is not a Google Drive remote in {config_path}. "
                f"Available Drive remotes: {', '.join(drive_sections)}"
            )
        chosen = target
    else:
        # Prefer a drive remote that already carries client_id, client_secret, and token
        for sec in drive_sections:
            if (
                parser.get(sec, "client_id", fallback="").strip()
                and parser.get(sec, "client_secret", fallback="").strip()
                and parser.get(sec, "token", fallback="").strip()
            ):
                chosen = sec
                break
        if chosen is None:
            chosen = drive_sections[0]

    client_id = parser.get(chosen, "client_id", fallback="").strip()
    client_secret = parser.get(chosen, "client_secret", fallback="").strip()
    raw_token = parser.get(chosen, "token", fallback="").strip()
    if not raw_token:
        raise ValueError(f"Remote [{chosen}] in {config_path} has no 'token' field.")

    try:
        token_obj = json.loads(raw_token)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Remote [{chosen}] has malformed JSON in 'token': {exc}") from exc

    if not isinstance(token_obj, dict):
        raise ValueError(f"Remote [{chosen}] 'token' JSON must be an object.")

    raw_refresh = token_obj.get("refresh_token")
    if not isinstance(raw_refresh, str):
        raise ValueError(f"Remote [{chosen}] token JSON does not contain a string 'refresh_token'.")
    refresh_token = raw_refresh.strip()
    if not refresh_token:
        raise ValueError(f"Remote [{chosen}] token JSON does not contain a 'refresh_token'.")

    env_map = {
        "GDRIVE_CLIENT_ID": client_id,
        "GDRIVE_CLIENT_SECRET": client_secret,
        "GDRIVE_REFRESH_TOKEN": refresh_token,
        "GDRIVE_QUEUE_FOLDER_ID": queue_folder_id,
        "GDRIVE_RESULTS_FOLDER_ID": results_folder_id,
    }
    return chosen, env_map


def _mask(val: str) -> str:
    if len(val) <= 20:
        return "***" if val else "<EMPTY>"
    return f"{val[:6]}...{val[-4:]}"


def main(argv: list[str] | None = None) -> int:
    default_cfg = os.environ.get("RCLONE_CONFIG", "").strip() or str(
        Path.home() / ".config" / "rclone" / "rclone.conf"
    )
    ap = argparse.ArgumentParser(
        description="Format Google Drive OAuth env vars from rclone.conf for Render -> Environment."
    )
    ap.add_argument("--config", default=default_cfg, help="Path to rclone.conf")
    ap.add_argument("--remote", help="Specific rclone remote name (defaults to first Google Drive remote)")
    ap.add_argument("--queue-folder-id", default=DEFAULT_QUEUE_FOLDER_ID)
    ap.add_argument("--results-folder-id", default=DEFAULT_RESULTS_FOLDER_ID)
    ap.add_argument("--masked", action="store_true", help="Mask secret values for safe terminal preview")
    args = ap.parse_args(argv)

    try:
        chosen, env_map = extract_drive_env_from_rclone(
            Path(args.config).expanduser(),
            remote_name=args.remote,
            queue_folder_id=args.queue_folder_id,
            results_folder_id=args.results_folder_id,
        )
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    print(f"# Extracted from rclone remote [{chosen}] — paste into Render -> Environment ('Add from .env')", file=sys.stderr)
    if not env_map["GDRIVE_CLIENT_ID"] or not env_map["GDRIVE_CLIENT_SECRET"]:
        print(
            "WARNING: client_id or client_secret is empty in rclone.conf (remote uses rclone's internal client). "
            "Configure your own Google OAuth Desktop/Web client in rclone or supply GDRIVE_CLIENT_ID / GDRIVE_CLIENT_SECRET.",
            file=sys.stderr,
        )

    if not args.masked:
        print(
            "WARNING: Printing unmasked OAuth credentials to stdout; redirect to a private file or pass --masked for terminal preview.",
            file=sys.stderr,
        )

    for key, val in env_map.items():
        shown = _mask(val) if (args.masked and key in {"GDRIVE_CLIENT_ID", "GDRIVE_CLIENT_SECRET", "GDRIVE_REFRESH_TOKEN"}) else val
        print(f"{key}={shown}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
