"""Validate a Nikto web-scan capture and append its ground truth (ARG-61, FR-LAB-04, FR-LAB-05).

Thin launcher for ``argus.lab.nikto`` so the check can be started by its path:

    uv run python lab/nikto/validate_nikto.py lab/nikto/captures/<capture_id> \
        --write-manifest lab/nikto/manifest.json --append-labels

The logic, and its tests, live in ``src/argus/lab/nikto.py``.
"""

from __future__ import annotations

import sys

from argus.lab.nikto import main

if __name__ == "__main__":
    sys.exit(main())
