"""Validate a normal-only baseline capture (ARG-59, FR-LAB-02, AT-13).

Thin launcher for ``argus.lab.capture`` so the check can be started by its path:

    uv run python lab/baseline/validate_baseline.py lab/baseline/captures/<capture_id> \
        --write-manifest lab/baseline/manifest.json

The logic, and its tests, live in ``src/argus/lab/capture.py``.
"""

from __future__ import annotations

import sys

from argus.lab.capture import main

if __name__ == "__main__":
    sys.exit(main())
