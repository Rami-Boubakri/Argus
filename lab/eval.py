"""Score the four detectors on the held-out test period (ARG-62, FR-EVAL-01..06, AT-14).

Thin launcher for ``argus.lab.evaluation`` so the evaluation can be started by its path:

    uv run python lab/eval.py --events data/lab-events.jsonl --alerts data/lab-alerts.jsonl \
        --labels lab/ground_truth/labels.csv --output reports/evaluation.json

The logic, and its tests, live in ``src/argus/lab/evaluation.py``.
"""

from __future__ import annotations

import sys

from argus.lab.evaluation import main

if __name__ == "__main__":
    sys.exit(main())
