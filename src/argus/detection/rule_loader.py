"""Safely load and validate ARGUS YAML detection rules."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator
from jsonschema.exceptions import ValidationError

logger = logging.getLogger(__name__)

RULE_SCHEMA_PATH = Path(__file__).with_name("rule_schema.json")


class RuleValidationError(ValueError):
    """Raised when a detection rule cannot be loaded or validated."""


def load_rule_schema() -> dict[str, Any]:
    """Load and validate the centralized JSON rule schema."""
    schema: dict[str, Any] = json.loads(RULE_SCHEMA_PATH.read_text(encoding="utf-8"))

    Draft202012Validator.check_schema(schema)

    return schema


def load_rule(
    path: Path,
    *,
    schema: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Safely load and validate one YAML detection rule."""
    if schema is None:
        schema = load_rule_schema()

    try:
        with path.open("r", encoding="utf-8") as file:
            rule = yaml.safe_load(file)

    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        raise RuleValidationError(f"{path}: unable to load YAML rule: {exc}") from exc

    try:
        Draft202012Validator(schema).validate(rule)

    except ValidationError as exc:
        location = ".".join(str(part) for part in exc.absolute_path)
        location = location or "<root>"

        raise RuleValidationError(f"{path}: invalid rule at {location}: {exc.message}") from exc

    if not isinstance(rule, dict):
        raise RuleValidationError(f"{path}: rule must be a mapping")

    # JSON Schema accepts integral floats such as 73.0.
    # Normalize them for compatibility with the Event/Alert contract.
    rule["score"] = int(rule["score"])
    rule["threshold"]["count"] = int(rule["threshold"]["count"])
    rule["threshold"]["window_seconds"] = int(rule["threshold"]["window_seconds"])

    return rule


def load_rules(directory: Path) -> list[dict[str, Any]]:
    """Recursively load valid YAML rules and report invalid files."""
    if not directory.is_dir():
        raise NotADirectoryError(directory)

    schema = load_rule_schema()

    rules: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for path in sorted(directory.rglob("*")):
        if not path.is_file():
            continue

        if path.suffix.lower() not in {".yaml", ".yml"}:
            continue

        try:
            rule = load_rule(path, schema=schema)

            rule_id = rule["id"]

            if rule_id in seen_ids:
                raise RuleValidationError(f"{path}: duplicate rule ID: {rule_id}")

        except RuleValidationError as exc:
            logger.warning("Rejected detection rule: %s", exc)
            continue

        seen_ids.add(rule_id)
        rules.append(rule)

    logger.info(
        "Loaded %d valid detection rules from %s",
        len(rules),
        directory,
    )

    return rules
