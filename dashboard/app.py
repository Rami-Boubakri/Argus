"""Explore the enriched alerts in a local web page (ARG-68, FR-RPT-05, AT-22).

Thin launcher for ``argus.reporting.dashboard`` so the optional dashboard can be started by
its path:

    uv run python dashboard/app.py --alerts data/alerts.enriched.jsonl

It needs the optional Flask extra (``uv sync --extra dashboard``). The logic, and its
tests, live in ``src/argus/reporting/dashboard.py``.
"""

from __future__ import annotations

import sys

try:
    from argus.reporting.dashboard import main
except ModuleNotFoundError as exc:
    if exc.name != "flask":
        raise
    sys.exit("Flask is not installed. Install the optional extra: uv sync --extra dashboard")

if __name__ == "__main__":
    sys.exit(main())
