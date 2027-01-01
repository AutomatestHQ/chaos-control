"""Keep the repository `security` package ahead of `tests/` on sys.path and isolate live systemd."""
from __future__ import annotations

import os
import sys
from pathlib import Path

_ROOT = str(Path(__file__).resolve().parents[1])
if _ROOT in sys.path:
    sys.path.remove(_ROOT)
sys.path.insert(0, _ROOT)

# Fail closed if any test attempts to touch live ~/.config/systemd/user/ (#461).
os.environ.setdefault("CHAOS_TEST_FORBID_LIVE_SYSTEMD", "1")
