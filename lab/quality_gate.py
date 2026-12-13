"""Run the detection quality gate by its path (ARG-73).

Thin launcher for ``argus.lab.quality_gate``, like ``lab/eval.py``:

    uv run python lab/quality_gate.py

The logic, and its tests, live in ``src/argus/lab/quality_gate.py``.
"""

from __future__ import annotations

import sys

from argus.lab.quality_gate import main

if __name__ == "__main__":
    sys.exit(main())
