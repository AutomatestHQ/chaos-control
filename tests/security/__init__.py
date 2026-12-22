"""Test package that must not shadow the repository `security` package.

Pytest may put `tests/` on `sys.path`, which would otherwise make `import security`
resolve here. Re-export the real package path so production imports keep working.
"""
from __future__ import annotations

from pathlib import Path

_HERE = Path(__file__).resolve().parent
_REAL = _HERE.parents[1] / "security"
__path__ = [str(_HERE), str(_REAL)]

_real_init = _REAL / "__init__.py"
if _real_init.is_file():
    exec(compile(_real_init.read_text(encoding="utf-8"), str(_real_init), "exec"), globals())
