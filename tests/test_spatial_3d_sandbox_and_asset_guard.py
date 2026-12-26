#!/usr/bin/env python3
"""Unit tests for ChaosControl Spatial3dSandboxLease (MAX_APPROVALS=1) and .glb/.vox SSRF/symlink guard."""
from __future__ import annotations

import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

from core import spatial_3d_sandbox_and_asset_guard as guard


def _pack_glb(doc: dict[str, object], bin_payload: bytes = b"\x00\x00\x00\x00") -> bytes:
    jraw = json.dumps(doc, separators=(",", ":")).encode("utf-8")
    jpad = (4 - (len(jraw) % 4)) % 4
    jchunk = jraw + (b" " * jpad)
    bpad = (4 - (len(bin_payload) % 4)) % 4
    bchunk = bin_payload + (b"\x00" * bpad)
    total = 12 + 8 + len(jchunk) + 8 + len(bchunk)
    return (
        struct.pack("<3I", 0x46546C67, 2, total)
        + struct.pack("<2I", len(jchunk), 0x4E4F534A)
        + jchunk
        + struct.pack("<2I", len(bchunk), 0x004E4942)
        + bchunk
    )


def _pack_raw_glb_json(raw_json: bytes, extra_chunks: bytes = b"") -> bytes:
    jpad = (4 - (len(raw_json) % 4)) % 4
    jchunk = raw_json + (b" " * jpad)
    total = 12 + 8 + len(jchunk) + len(extra_chunks)
    return (
        struct.pack("<3I", 0x46546C67, 2, total)
        + struct.pack("<2I", len(jchunk), 0x4E4F534A)
        + jchunk
        + extra_chunks
    )


def _pack_vox(payload: bytes = b"", children: bytes = b"") -> bytes:
    return b"VOX " + struct.pack("<i", 150) + b"MAIN" + struct.pack("<2I", len(payload), len(children)) + payload + children


class Spatial3dSandboxAndAssetGuardTests(unittest.TestCase):
    def test_single_approval_law_and_frozen_baseline(self) -> None:
        self.assertEqual(guard.FROZEN_APP_VERSION, "4.0.3")
        self.assertEqual(guard.FROZEN_VERSION_CODE, 38)
        self.assertEqual(guard.MAX_APPROVALS, 1)
        self.assertEqual(guard.MID_RUN_APPROVALS_ALLOWED, 0)
        self.assertEqual(guard.POST_RUN_APPROVALS_ALLOWED, 0)
        with self.assertRaises(guard.SpatialGuardError) as unleased:
            guard.require_spatial_mutation_lease(None)
        self.assertEqual(unleased.exception.status_code, 403)

        bad_lease = guard.Spatial3dSandboxLease("camp-1", "/tmp", max_approval_budget=2, approvals_consumed=2)
        with self.assertRaises(guard.SpatialGuardError) as over:
            guard.require_spatial_mutation_lease(bad_lease)
        self.assertEqual(over.exception.status_code, 409)

        bool_lease = guard.Spatial3dSandboxLease("camp-b", "/tmp", max_approval_budget=True, approvals_consumed=True)  # type: ignore[arg-type]
        with self.assertRaises(guard.SpatialGuardError) as over_bool:
            guard.require_spatial_mutation_lease(bool_lease)
        self.assertEqual(over_bool.exception.status_code, 409)

        post_lease = guard.Spatial3dSandboxLease("camp-p", "/tmp", post_run_approval_policy="ALLOW")
        with self.assertRaises(guard.SpatialGuardError) as post_err:
            guard.require_spatial_mutation_lease(post_lease)
        self.assertEqual(post_err.exception.code, "POST_RUN_APPROVAL_FORBIDDEN")

    def test_valid_glb_vox_and_ssrf_taint_spdx_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lease = guard.Spatial3dSandboxLease("camp-ok", str(root))

            clean_glb = root / "model.glb"
            clean_glb.write_bytes(
                _pack_glb({
                    "asset": {"version": "2.0", "extras": {"boolean_approximate": False, "spdx": "Apache-2.0"}},
                    "buffers": [{"byteLength": 4, "uri": "data:application/octet-stream;base64,AAAAAA=="}],
                })
            )
            res = guard.inspect_confined_spatial_asset(lease, clean_glb)
            self.assertTrue(res["ok"])
            self.assertEqual(res["format"], "glb")

            clean_vox = root / "tile.vox"
            clean_vox.write_bytes(_pack_vox())
            vres = guard.inspect_confined_spatial_asset(lease, clean_vox)
            self.assertTrue(vres["ok"])
            self.assertEqual(vres["format"], "vox")

            bad_vox = root / "trailing.vox"
            bad_vox.write_bytes(_pack_vox() + b"JUNK")
            with self.assertRaises(guard.SpatialGuardError) as vox_err:
                guard.inspect_confined_spatial_asset(lease, bad_vox)
            self.assertEqual(vox_err.exception.code, "VOX_MAIN_INVALID")

            ssrf_glb = root / "ssrf.glb"
            ssrf_glb.write_bytes(
                _pack_glb({"asset": {"version": "2.0"}, "buffers": [{"byteLength": 4, "uri": "http://169.254.169.254/latest/meta-data"}]})
            )
            with self.assertRaises(guard.SpatialGuardError) as ssrf_ctx:
                guard.inspect_confined_spatial_asset(lease, ssrf_glb)
            self.assertEqual(ssrf_ctx.exception.code, "GLTF_EXTERNAL_URI_SSRF_BLOCKED")

            ext_uri_glb = root / "ext_uri.glb"
            ext_uri_glb.write_bytes(
                _pack_glb({"asset": {"version": "2.0"}, "extensions": {"CUSTOM_ext": {"uri": "file:///etc/passwd"}}})
            )
            with self.assertRaises(guard.SpatialGuardError) as ext_ctx:
                guard.inspect_confined_spatial_asset(lease, ext_uri_glb)
            self.assertEqual(ext_ctx.exception.code, "GLTF_EXTERNAL_URI_SSRF_BLOCKED")

            taint_glb = root / "taint.glb"
            taint_glb.write_bytes(_pack_glb({"asset": {"version": "2.0", "extras": {"boolean_approximate": True}}}))
            with self.assertRaises(guard.SpatialGuardError) as taint_ctx:
                guard.inspect_confined_spatial_asset(lease, taint_glb)
            self.assertEqual(taint_ctx.exception.code, "GLTF_APPROXIMATE_TAINT_REJECTED")

            str_taint_glb = root / "str_taint.glb"
            str_taint_glb.write_bytes(_pack_glb({"asset": {"version": "2.0", "extras": {"boolean_approximate": "true"}}}))
            with self.assertRaises(guard.SpatialGuardError) as st_ctx:
                guard.inspect_confined_spatial_asset(lease, str_taint_glb)
            self.assertEqual(st_ctx.exception.code, "GLTF_APPROXIMATE_TAINT_REJECTED")

            gpl_glb = root / "gpl.glb"
            gpl_glb.write_bytes(_pack_glb({"asset": {"version": "2.0", "extras": {"spdx": "GPL-3.0-or-later"}}}))
            with self.assertRaises(guard.SpatialGuardError) as spdx_ctx:
                guard.inspect_confined_spatial_asset(lease, gpl_glb)
            self.assertEqual(spdx_ctx.exception.code, "GLTF_SPDX_FORBIDDEN")

            nan_jraw = b'{"asset":{"version":"2.0"},"x":NaN}  '
            nan_jraw += b" " * ((4 - (len(nan_jraw) % 4)) % 4)
            nan_glb = root / "nan.glb"
            nan_glb.write_bytes(
                struct.pack("<3I", 0x46546C67, 2, 20 + len(nan_jraw))
                + struct.pack("<2I", len(nan_jraw), 0x4E4F534A)
                + nan_jraw
            )
            with self.assertRaises(guard.SpatialGuardError) as nan_ctx:
                guard.inspect_confined_spatial_asset(lease, nan_glb)
            self.assertEqual(nan_ctx.exception.code, "GLB_JSON_CHUNK_INVALID")

    def test_symlink_leaf_and_intermediate_dir_and_traversal_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside_tmp:
            root = Path(tmp)
            outside_dir = Path(outside_tmp)
            outside = outside_dir / "secret.glb"
            outside.write_bytes(_pack_glb({"asset": {"version": "2.0"}}))
            lease = guard.Spatial3dSandboxLease("camp-sym", str(root))

            # Leaf symlink rejected via O_NOFOLLOW
            sym_file = root / "escape.glb"
            os.symlink(outside, sym_file)
            with self.assertRaises(guard.SpatialGuardError) as leaf_err:
                guard.inspect_confined_spatial_asset(lease, sym_file)
            self.assertEqual(leaf_err.exception.code, "ASSET_OPEN_DENIED")

            # Intermediate symlink directory rejected before opening leaf
            sym_dir = root / "sub"
            os.symlink(outside_dir, sym_dir)
            with self.assertRaises(guard.SpatialGuardError) as dir_err:
                guard.inspect_confined_spatial_asset(lease, Path("sub/secret.glb"))
            self.assertEqual(dir_err.exception.code, "ASSET_OPEN_DENIED")

            # Path traversal and ADS colons rejected
            for bad_path in (Path("../secret.glb"), Path("evil:stream.glb")):
                with self.assertRaises(guard.SpatialGuardError) as trav_err:
                    guard.inspect_confined_spatial_asset(lease, bad_path)
                self.assertEqual(trav_err.exception.code, "ASSET_ROOT_ESCAPE")

            # Unsupported extension rejected
            with self.assertRaises(guard.SpatialGuardError) as ext_err:
                guard.inspect_confined_spatial_asset(lease, Path("bad.obj"))
            self.assertEqual(ext_err.exception.code, "ASSET_EXTENSION_FORBIDDEN")

    def test_csg_complexity_bomb_guard(self) -> None:
        self.assertGreater(guard.verify_csg_work_budget(100, 200, 2), 0)
        with self.assertRaises(guard.SpatialGuardError):
            guard.verify_csg_work_budget(6000, 12000, 2)
        with self.assertRaises(guard.SpatialGuardError):
            guard.verify_csg_work_budget(10**12, 10**12, 0)
        with self.assertRaises(guard.SpatialGuardError):
            guard.verify_csg_work_budget(10**5000, 1, 1)
        with self.assertRaises(guard.SpatialGuardError):
            guard.verify_csg_work_budget(True, 10, 1)  # type: ignore[arg-type]

    def test_r1_glb_chunk_dup_keys_nested_extras_and_vox_child_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lease = guard.Spatial3dSandboxLease("camp-r1", str(root))

            smuggled_json = b'{"asset":{"version":"2.0"}} '
            extra_json_chunk = struct.pack("<2I", len(smuggled_json), 0x4E4F534A) + smuggled_json
            dup_glb = root / "dup_chunk.glb"
            dup_glb.write_bytes(_pack_raw_glb_json(b'{"asset":{"version":"2.0"}}', extra_json_chunk))
            with self.assertRaises(guard.SpatialGuardError) as dc_err:
                guard.inspect_confined_spatial_asset(lease, dup_glb)
            self.assertEqual(dc_err.exception.code, "GLB_CHUNK_INVALID")

            bin_chunk = struct.pack("<2I", 4, 0x004E4942) + b"\x00\x00\x00\x00"
            twobin = root / "twobin.glb"
            twobin.write_bytes(_pack_raw_glb_json(b'{"asset":{"version":"2.0"}}', bin_chunk + bin_chunk))
            with self.assertRaises(guard.SpatialGuardError) as tb_err:
                guard.inspect_confined_spatial_asset(lease, twobin)
            self.assertEqual(tb_err.exception.code, "GLB_CHUNK_INVALID")

            dup_key = root / "dup_key.glb"
            dup_key.write_bytes(
                _pack_raw_glb_json(b'{"asset":{"version":"2.0","extras":{"spdx":"GPL-3.0","spdx":"MIT"}}}')
            )
            with self.assertRaises(guard.SpatialGuardError) as dk_err:
                guard.inspect_confined_spatial_asset(lease, dup_key)
            self.assertEqual(dk_err.exception.code, "GLB_JSON_CHUNK_INVALID")

            for fname, doc, expected in (
                ("upper_uri.glb", {"asset": {"version": "2.0"}, "buffers": [{"URI": "http://169.254.169.254/"}]}, "GLTF_EXTERNAL_URI_SSRF_BLOCKED"),
                ("ext_uris.glb", {"asset": {"version": "2.0"}, "extensions": {"E": {"uris": ["file:///etc/passwd"]}}}, "GLTF_EXTERNAL_URI_SSRF_BLOCKED"),
                ("nested_spdx.glb", {"asset": {"version": "2.0"}, "nodes": [{"extras": {"SPDX": "AGPL-3.0"}}]}, "GLTF_SPDX_FORBIDDEN"),
                ("zero_taint.glb", {"asset": {"version": "2.0", "extras": {"boolean_approximate": 0}}}, "GLTF_APPROXIMATE_TAINT_REJECTED"),
            ):
                p = root / fname
                p.write_bytes(_pack_glb(doc))
                with self.assertRaises(guard.SpatialGuardError) as err:
                    guard.inspect_confined_spatial_asset(lease, p)
                self.assertEqual(err.exception.code, expected)

            valid_child = b"SIZE" + struct.pack("<2I", 12, 0) + struct.pack("<3I", 1, 1, 1)
            clean_vox = root / "child_ok.vox"
            clean_vox.write_bytes(_pack_vox(children=valid_child))
            self.assertTrue(guard.inspect_confined_spatial_asset(lease, clean_vox)["ok"])

            bad_child = b"SIZE" + struct.pack("<2I", 0xFFFFFFFF, 0)
            bad_vox = root / "bad_child.vox"
            bad_vox.write_bytes(_pack_vox(children=bad_child))
            with self.assertRaises(guard.SpatialGuardError) as vox_err:
                guard.inspect_confined_spatial_asset(lease, bad_vox)
            self.assertEqual(vox_err.exception.code, "VOX_MAIN_INVALID")

    def test_r2_alias_intermediate_symlink_fullwidth_spdx_copyright_and_base64_uri(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ws"
            root.mkdir()
            secret_dir = root / "secret_dir" / "inner"
            secret_dir.mkdir(parents=True)
            (secret_dir / "a.glb").write_bytes(_pack_glb({"asset": {"version": "2.0"}}))
            sym_inside = root / "sym_dir"
            os.symlink(root / "secret_dir", sym_inside)
            alias = Path(tmp) / "alias"
            os.symlink(root, alias)
            lease = guard.Spatial3dSandboxLease("camp-r2", str(root))

            with self.assertRaises(guard.SpatialGuardError) as alias_err:
                guard.inspect_confined_spatial_asset(lease, alias / "sym_dir" / "inner" / "a.glb")
            self.assertEqual(alias_err.exception.code, "ASSET_OPEN_DENIED")

            with self.assertRaises(guard.SpatialGuardError) as alias_dot_err:
                guard.inspect_confined_spatial_asset(lease, alias / "secret_dir" / ".." / "secret_dir" / "inner" / "a.glb")
            self.assertEqual(alias_dot_err.exception.code, "ASSET_ROOT_ESCAPE")

            for fname, doc, expected in (
                ("root_spdx.glb", {"asset": {"version": "2.0"}, "spdx": "GPL-3.0"}, "GLTF_SPDX_FORBIDDEN"),
                ("copy_spdx.glb", {"asset": {"version": "2.0", "copyright": "AGPL-3.0-only"}}, "GLTF_SPDX_FORBIDDEN"),
                ("fw_spdx.glb", {"asset": {"version": "2.0", "extras": {"spdx": "\uff27\uff30\uff2c-3.0"}}}, "GLTF_SPDX_FORBIDDEN"),
                ("bad_b64.glb", {"asset": {"version": "2.0"}, "buffers": [{"byteLength": 4, "uri": "data:application/octet-stream;base64,http://evil/<script>"}]}, "GLTF_EXTERNAL_URI_SSRF_BLOCKED"),
            ):
                p = root / fname
                p.write_bytes(_pack_glb(doc))
                with self.assertRaises(guard.SpatialGuardError) as err:
                    guard.inspect_confined_spatial_asset(lease, p)
                self.assertEqual(err.exception.code, expected, fname)


if __name__ == "__main__":
    unittest.main()
