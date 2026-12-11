"""Inspect recorded SSH evidence for ARG-60."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from argus.lab.capture import (
    WINDOW_MINUTES,
    make_rule_detector,
    verify_manifest,
)
from argus.lab.hydra import DEFAULT_LABELS, validate_capture
from argus.lab.hydra_manifest import (
    build_validated_manifest,
    write_manifest,
)
from argus.lab.nikto import append_label


def main(argv: list[str] | None = None) -> int:
    """Validate recorded evidence and export its metadata."""

    parser = argparse.ArgumentParser(description="Validate recorded SSH evidence (ARG-60)")

    parser.add_argument("directory", type=Path)

    parser.add_argument(
        "--rules",
        type=Path,
        default=Path("rules"),
    )

    parser.add_argument(
        "--window-minutes",
        type=int,
        default=WINDOW_MINUTES,
    )

    parser.add_argument(
        "--write-manifest",
        type=Path,
    )

    parser.add_argument(
        "--append-labels",
        nargs="?",
        type=Path,
        const=DEFAULT_LABELS,
    )

    parser.add_argument(
        "--verify",
        type=Path,
    )

    args = parser.parse_args(argv)

    try:
        if args.verify is not None:
            problems = verify_manifest(
                args.directory,
                args.verify,
            )

            for problem in problems:
                print(f"MISMATCH: {problem}")

            print("VERIFY: FAIL" if problems else "VERIFY: OK")
            return 1 if problems else 0

        result = validate_capture(
            args.directory,
            detector=make_rule_detector(args.rules),
            window_minutes=args.window_minutes,
        )

        print(f"Capture: {result.meta.capture.capture_id}")
        print(f"Source: {result.meta.source_ip}")
        print(f"Target: {result.meta.target}")
        print(f"Authentication events: {result.auth.events}")
        print(f"Web events: {result.web.events}")
        print(f"Failures: {result.inspection.failures}")
        print(f"Successes: {result.inspection.successes}")
        print(f"Authentication feature rows: {result.auth.feature_rows}")
        print(f"Web feature rows: {result.web.feature_rows}")
        print(f"Rule alerts: {result.inspection.rule_alerts}")

        for problem in result.inspection.problems:
            print(f"Problem: {problem}")

        if not result.passed:
            print("RESULT: FAIL")
            return 1

        print("Ground truth:", result.label.as_csv())

        if args.append_labels is not None:
            added = append_label(
                args.append_labels,
                result.label,
            )

            if added:
                print(f"Label appended: {args.append_labels}")
            else:
                print("Label already exists")

        if args.write_manifest is not None:
            manifest = build_validated_manifest(
                result,
                args.window_minutes,
            )

            write_manifest(
                manifest,
                args.write_manifest,
            )

            print(f"Manifest written: {args.write_manifest}")

        print("RESULT: PASS")
        return 0

    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
