#!/usr/bin/env python3
"""Run unittest modules in parallel processes. Fail closed; preserve the full test count."""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path


def _modules(start: Path) -> list[str]:
    prefix = "tests" if start.name == "tests" else start.name
    return [f"{prefix}.{path.stem}" for path in sorted(start.glob("test_*.py"))]


def _run_module(module: str, verbosity: int) -> tuple[str, int, str]:
    cmd = [sys.executable, "-W", "error::SyntaxWarning", "-m", "unittest", module]
    if verbosity:
        cmd.append("-v")
    env = os.environ.copy()
    repo = Path(__file__).resolve().parents[2]
    extra = os.pathsep.join([str(repo), str(repo / "relay-server"), str(repo / "desktop-agent")])
    env["PYTHONPATH"] = extra + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False, cwd=str(repo))
    out = (proc.stdout or "") + (proc.stderr or "")
    return module, proc.returncode, out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("-s", "--start", default="tests")
    parser.add_argument("-v", "--verbose", action="store_true")
    parser.add_argument("-j", "--jobs", type=int, default=max(1, (os.cpu_count() or 2)))
    args = parser.parse_args()
    start = Path(args.start)
    modules = _modules(start)
    if not modules:
        print(f"no test modules under {start}", file=sys.stderr)
        return 1
    failures = 0
    ran = 0
    with ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futs = [pool.submit(_run_module, mod, 2 if args.verbose else 1) for mod in modules]
        for fut in as_completed(futs):
            module, rc, out = fut.result()
            sys.stdout.write(out)
            if not out.endswith("\n"):
                sys.stdout.write("\n")
            for line in out.splitlines():
                if line.startswith("Ran ") and " test" in line:
                    try:
                        ran += int(line.split()[1])
                    except (IndexError, ValueError):
                        pass
            if rc != 0:
                failures += 1
                print(f"MODULE_FAILED {module} rc={rc}", file=sys.stderr)
    print(f"PARALLEL_RAN {ran} MODULES {len(modules)} FAILURES {failures}")
    return 0 if failures == 0 and ran > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
