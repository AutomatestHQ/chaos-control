#!/usr/bin/env python3
"""Run unittest work units in parallel processes, optionally sharded across CI jobs.

Fail closed:
* every discovered ``tests/test_*.py`` module is assigned to exactly one shard;
* heavy tests listed in ``test_durations.json`` run as their own units; a listed name that no
  longer exists fails the run (stale split entries cannot silently drop tests);
* every unit must report ``Ran N tests``; a shard that runs zero tests fails.

Scheduling is longest-processing-time-first both across shards (deterministic, every job computes
the same partition) and inside a shard's process pool.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DURATIONS = Path(__file__).with_name("test_durations.json")
DEFAULT_MODULE_COST = 1.0
MIN_REST_COST = 0.3


@dataclass(frozen=True)
class Unit:
    module: str
    only: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    cost: float = DEFAULT_MODULE_COST

    @property
    def label(self) -> str:
        if self.only:
            return f"{self.module}::{','.join(self.only)}"
        if self.exclude:
            return f"{self.module} (rest)"
        return self.module


def _modules(start: Path) -> list[str]:
    prefix = "tests" if start.name == "tests" else start.name
    mods = [f"{prefix}.{path.stem}" for path in sorted(start.glob("test_*.py"))]
    security_dir = start / "security"
    if start.name == "tests" and security_dir.is_dir():
        mods.extend(f"{prefix}.security.{path.stem}" for path in sorted(security_dir.glob("test_*.py")))
    return mods


def load_durations(path: Path = DURATIONS) -> dict:
    if not path.is_file():
        return {"modules": {}, "split": {}}
    doc = json.loads(path.read_text(encoding="utf-8"))
    return {"modules": dict(doc.get("modules") or {}), "split": dict(doc.get("split") or {})}


def build_units(modules: list[str], durations: dict) -> list[Unit]:
    units: list[Unit] = []
    for mod in modules:
        split = {str(k): float(v) for k, v in (durations["split"].get(mod) or {}).items()}
        mod_cost = float(durations["modules"].get(mod, DEFAULT_MODULE_COST))
        for name in sorted(split):
            units.append(Unit(mod, only=(name,), cost=split[name]))
        rest = max(MIN_REST_COST, mod_cost - sum(split.values())) if split else mod_cost
        units.append(Unit(mod, exclude=tuple(sorted(split)), cost=rest))
    return units


def shard_units(units: list[Unit], shards: int) -> list[list[Unit]]:
    """Deterministic LPT partition: each unit lands in exactly one shard."""
    shards = max(1, int(shards))
    buckets: list[list[Unit]] = [[] for _ in range(shards)]
    loads = [0.0] * shards
    for unit in sorted(units, key=lambda u: (-u.cost, u.label)):
        idx = min(range(shards), key=lambda i: (round(loads[i], 6), i))
        buckets[idx].append(unit)
        loads[idx] += unit.cost
    return buckets


def _flatten(suite: unittest.TestSuite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _flatten(item)
        else:
            yield item


def _method_name(test: unittest.TestCase) -> str:
    return test.id().rsplit(".", 1)[-1]


def run_child(module: str, only: list[str], exclude: list[str], verbosity: int) -> int:
    suite = unittest.defaultTestLoader.loadTestsFromName(module)
    tests = list(_flatten(suite))
    names = {_method_name(t) for t in tests}
    missing = sorted(set(only + exclude) - names)
    if missing:
        print(f"STALE_SPLIT_ENTRY {module}: {missing}", file=sys.stderr)
        return 3
    if only:
        tests = [t for t in tests if _method_name(t) in only]
    elif exclude:
        tests = [t for t in tests if _method_name(t) not in exclude]
    result = unittest.TextTestRunner(verbosity=verbosity).run(unittest.TestSuite(tests))
    return 0 if result.wasSuccessful() else 1


def _run_unit(unit: Unit, verbosity: int) -> tuple[Unit, int, str]:
    cmd = [sys.executable, "-W", "error::SyntaxWarning", str(Path(__file__).resolve()), "--child", unit.module,
           "-V", str(verbosity)]
    if unit.only:
        cmd += ["--only", ",".join(unit.only)]
    if unit.exclude:
        cmd += ["--exclude", ",".join(unit.exclude)]
    env = os.environ.copy()
    extra = os.pathsep.join([str(REPO), str(REPO / "relay-server"), str(REPO / "desktop-agent")])
    env["PYTHONPATH"] = extra + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    with tempfile.TemporaryDirectory(prefix="cc-unit-state-") as state_dir:
        state_root = Path(state_dir)
        env["CHAOS_SESSION_LOCK_DIR"] = str(state_root / "session-locks")
        env["CHAOS_CONTROL_OVERLAY_DIR"] = str(state_root / "overlay")
        env["CHAOS_CONTROL_HUD_STATUS_FILE"] = str(state_root / "terminal-hud.json")
        env["CHAOS_TEST_FORBID_LIVE_SYSTEMD"] = "1"
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False, cwd=str(REPO))
    return unit, proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def _parse_shard(text: str) -> tuple[int, int]:
    idx, _, total = text.partition("/")
    i, n = int(idx), int(total)
    if n < 1 or not 1 <= i <= n:
        raise argparse.ArgumentTypeError("--shard must be i/n with 1 <= i <= n")
    return i, n


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("-s", "--start", default="tests")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("-j", "--jobs", type=int, default=max(1, (os.cpu_count() or 2)))
    parser.add_argument("--shard", type=_parse_shard, default=(1, 1))
    parser.add_argument("--list", action="store_true", help="print the shard plan and exit")
    parser.add_argument("--child")
    parser.add_argument("--only", default="")
    parser.add_argument("--exclude", default="")
    parser.add_argument("-V", "--child-verbosity", type=int, default=1)
    args = parser.parse_args()
    if args.child:
        def _split(s: str) -> list[str]:
            return [x for x in s.split(",") if x]

        return run_child(args.child, _split(args.only), _split(args.exclude), args.child_verbosity)

    modules = _modules(Path(args.start))
    if not modules:
        print(f"no test modules under {args.start}", file=sys.stderr)
        return 1
    units = build_units(modules, load_durations())
    idx, total = args.shard
    mine = shard_units(units, total)[idx - 1]
    if args.list:
        for unit in mine:
            print(f"{unit.cost:7.2f}  {unit.label}")
        print(f"SHARD {idx}/{total} UNITS {len(mine)} EST {sum(u.cost for u in mine):.1f}s")
        return 0
    failures = 0
    ran = 0
    verbosity = 2 if args.verbose else 1
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futs = [pool.submit(_run_unit, unit, verbosity) for unit in sorted(mine, key=lambda u: (-u.cost, u.label))]
        for fut in as_completed(futs):
            unit, rc, out = fut.result()
            sys.stdout.write(out if out.endswith("\n") else out + "\n")
            counted = False
            for line in out.splitlines():
                if line.startswith("Ran ") and " test" in line:
                    try:
                        ran += int(line.split()[1])
                        counted = True
                    except (IndexError, ValueError):
                        pass
            if rc != 0 or not counted:
                failures += 1
                print(f"UNIT_FAILED {unit.label} rc={rc} counted={counted}", file=sys.stderr)
    mods = len({u.module for u in mine})
    print(f"PARALLEL_RAN {ran} UNITS {len(mine)} MODULES {mods} SHARD {idx}/{total} FAILURES {failures}")
    return 0 if failures == 0 and ran > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
