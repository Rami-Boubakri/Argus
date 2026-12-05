"""Unit tests for the safe ARGUS YAML rule loader."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pytest
import yaml

from argus.detection.rule_loader import (
    RuleValidationError,
    load_rule,
    load_rule_schema,
    load_rules,
)


@pytest.fixture
def valid_rule() -> dict[str, Any]:
    """Return a valid authentication rule for testing."""
    return {
        "id": "SL-AUTH-001",
        "name": "SSH Brute Force",
        "description": "Repeated failed SSH login attempts",
        "ruleset": "auth",
        "score": 73,
        "mitre": {
            "tactic_id": "TA0006",
            "tactic_name": "Credential Access",
            "technique_id": "T1110",
            "technique_name": "Brute Force",
        },
        "match": {
            "dataset": "system.auth",
            "action": "ssh_login",
            "outcome": "failure",
        },
        "threshold": {
            "count": 5,
            "window_seconds": 60,
            "group_by": ["source_ip"],
        },
    }


def write_rule(
    path: Path,
    rule: dict[str, Any],
) -> Path:
    """Write a YAML rule into a temporary test directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        yaml.safe_dump(rule),
        encoding="utf-8",
    )
    return path


def test_load_rule_schema() -> None:
    schema = load_rule_schema()

    assert schema["title"] == "ARGUS Detection Rule"
    assert schema["type"] == "object"
    assert schema["additionalProperties"] is False


def test_load_valid_auth_rule(
    tmp_path: Path,
    valid_rule: dict[str, Any],
) -> None:
    path = write_rule(tmp_path / "auth.yaml", valid_rule)

    rule = load_rule(path)

    assert rule == valid_rule
    assert rule["score"] == 73
    assert rule["threshold"]["count"] == 5


def test_load_valid_web_rule(
    tmp_path: Path,
    valid_rule: dict[str, Any],
) -> None:
    valid_rule["id"] = "SL-WEB-TEST"
    valid_rule["name"] = "Repeated HTTP 404"
    valid_rule["ruleset"] = "web"
    valid_rule["match"] = {
        "dataset": "apache.access",
        "action": "http_request",
        "http_status_code": 404,
    }

    path = write_rule(tmp_path / "web.yaml", valid_rule)

    rule = load_rule(path)

    assert rule["ruleset"] == "web"
    assert rule["match"]["http_status_code"] == 404


@pytest.mark.parametrize(
    "field",
    [
        "id",
        "name",
        "description",
        "ruleset",
        "score",
        "mitre",
        "match",
        "threshold",
    ],
)
def test_missing_required_field(
    tmp_path: Path,
    valid_rule: dict[str, Any],
    field: str,
) -> None:
    del valid_rule[field]

    path = write_rule(tmp_path / "invalid.yaml", valid_rule)

    with pytest.raises(RuleValidationError):
        load_rule(path)


@pytest.mark.parametrize(
    "score",
    [-1, 101, "high", True, 73.5],
)
def test_invalid_score(
    tmp_path: Path,
    valid_rule: dict[str, Any],
    score: Any,
) -> None:
    valid_rule["score"] = score

    path = write_rule(tmp_path / "invalid.yaml", valid_rule)

    with pytest.raises(RuleValidationError):
        load_rule(path)


@pytest.mark.parametrize("score", [0, 100])
def test_score_boundaries(
    tmp_path: Path,
    valid_rule: dict[str, Any],
    score: int,
) -> None:
    valid_rule["score"] = score

    path = write_rule(tmp_path / "valid.yaml", valid_rule)

    assert load_rule(path)["score"] == score


def test_integral_float_normalization(
    tmp_path: Path,
    valid_rule: dict[str, Any],
) -> None:
    valid_rule["score"] = 73.0
    valid_rule["threshold"]["count"] = 5.0
    valid_rule["threshold"]["window_seconds"] = 60.0

    path = write_rule(tmp_path / "valid.yaml", valid_rule)

    rule = load_rule(path)

    assert type(rule["score"]) is int
    assert type(rule["threshold"]["count"]) is int
    assert type(rule["threshold"]["window_seconds"]) is int


def test_severity_field_is_rejected(
    tmp_path: Path,
    valid_rule: dict[str, Any],
) -> None:
    valid_rule["severity"] = "high"

    path = write_rule(tmp_path / "invalid.yaml", valid_rule)

    with pytest.raises(RuleValidationError, match="severity"):
        load_rule(path)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("tactic_id", "INVALID"),
        ("technique_id", "INVALID"),
        ("technique_id", "T1110.01"),
    ],
)
def test_invalid_mitre_identifier(
    tmp_path: Path,
    valid_rule: dict[str, Any],
    field: str,
    value: str,
) -> None:
    valid_rule["mitre"][field] = value

    path = write_rule(tmp_path / "invalid.yaml", valid_rule)

    with pytest.raises(RuleValidationError):
        load_rule(path)


def test_unknown_match_field(
    tmp_path: Path,
    valid_rule: dict[str, Any],
) -> None:
    valid_rule["match"]["unknown_field"] = "value"

    path = write_rule(tmp_path / "invalid.yaml", valid_rule)

    with pytest.raises(RuleValidationError):
        load_rule(path)


@pytest.mark.parametrize(
    "group_by",
    [
        [],
        ["unknown_field"],
        ["source_ip", "source_ip"],
        ["category"],
    ],
)
def test_invalid_group_by(
    tmp_path: Path,
    valid_rule: dict[str, Any],
    group_by: list[str],
) -> None:
    valid_rule["threshold"]["group_by"] = group_by

    path = write_rule(tmp_path / "invalid.yaml", valid_rule)

    with pytest.raises(RuleValidationError):
        load_rule(path)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("count", 0),
        ("count", -1),
        ("window_seconds", 0),
        ("window_seconds", -1),
    ],
)
def test_invalid_threshold(
    tmp_path: Path,
    valid_rule: dict[str, Any],
    field: str,
    value: int,
) -> None:
    valid_rule["threshold"][field] = value

    path = write_rule(tmp_path / "invalid.yaml", valid_rule)

    with pytest.raises(RuleValidationError):
        load_rule(path)


def test_empty_match(
    tmp_path: Path,
    valid_rule: dict[str, Any],
) -> None:
    valid_rule["match"] = {}

    path = write_rule(tmp_path / "invalid.yaml", valid_rule)

    with pytest.raises(RuleValidationError):
        load_rule(path)


@pytest.mark.parametrize(
    "content",
    [
        "match: [",
        "",
        "- first\n- second\n",
        "---\nid: first\n---\nid: second\n",
    ],
)
def test_invalid_yaml_content(
    tmp_path: Path,
    content: str,
) -> None:
    path = tmp_path / "invalid.yaml"
    path.write_text(content, encoding="utf-8")

    with pytest.raises(RuleValidationError):
        load_rule(path)


def test_unsafe_yaml_tag_is_rejected(
    tmp_path: Path,
) -> None:
    path = tmp_path / "unsafe.yaml"

    path.write_text(
        "!!python/object:builtins.object {}",
        encoding="utf-8",
    )

    with pytest.raises(RuleValidationError, match="unable to load YAML"):
        load_rule(path)


def test_missing_rule_file(tmp_path: Path) -> None:
    with pytest.raises(RuleValidationError):
        load_rule(tmp_path / "missing.yaml")


def test_load_rules_skips_invalid_files(
    tmp_path: Path,
    valid_rule: dict[str, Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    write_rule(tmp_path / "auth" / "valid.yaml", valid_rule)

    invalid_path = tmp_path / "auth" / "invalid.yaml"
    invalid_path.write_text("score: 200", encoding="utf-8")

    valid_rule["id"] = "SL-WEB-TEST"
    valid_rule["ruleset"] = "web"
    valid_rule["match"] = {
        "dataset": "apache.access",
        "http_status_code": 404,
    }

    write_rule(tmp_path / "web" / "valid.yml", valid_rule)

    with caplog.at_level(logging.WARNING):
        rules = load_rules(tmp_path)

    assert len(rules) == 2
    assert {rule["id"] for rule in rules} == {
        "SL-AUTH-001",
        "SL-WEB-TEST",
    }

    assert "Rejected detection rule" in caplog.text
    assert "invalid.yaml" in caplog.text


def test_duplicate_rule_id(
    tmp_path: Path,
    valid_rule: dict[str, Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    write_rule(tmp_path / "a.yaml", valid_rule)

    valid_rule["name"] = "Duplicate rule"
    write_rule(tmp_path / "b.yaml", valid_rule)

    with caplog.at_level(logging.WARNING):
        rules = load_rules(tmp_path)

    assert len(rules) == 1
    assert rules[0]["name"] == "SSH Brute Force"
    assert "duplicate rule ID" in caplog.text


def test_non_yaml_files_are_ignored(
    tmp_path: Path,
    valid_rule: dict[str, Any],
) -> None:
    write_rule(tmp_path / "valid.yaml", valid_rule)

    (tmp_path / "README.md").write_text(
        "Not a detection rule",
        encoding="utf-8",
    )

    assert len(load_rules(tmp_path)) == 1


def test_empty_directory(tmp_path: Path) -> None:
    assert load_rules(tmp_path) == []


def test_missing_directory(tmp_path: Path) -> None:
    with pytest.raises(NotADirectoryError):
        load_rules(tmp_path / "missing")


# ---------------------------------------------------------
# EXTENDED RULE OPERATORS (ARG-32)
# ---------------------------------------------------------


def test_load_contains_condition(
    tmp_path: Path,
    valid_rule: dict[str, Any],
) -> None:
    valid_rule["match"]["message"] = {
        "contains": "for invalid user ",
    }

    path = write_rule(tmp_path / "contains.yml", valid_rule)

    assert load_rule(path) == valid_rule


@pytest.mark.parametrize(
    "condition",
    [
        {},
        {"contains": ""},
        {"contains": "   "},
        {"contains": 123},
        {"contains": None},
        {"contains": ["invalid user"]},
        {"regex": "invalid user"},
        {"contains": "invalid user", "extra": True},
    ],
)
def test_invalid_contains_condition(
    tmp_path: Path,
    valid_rule: dict[str, Any],
    condition: dict[str, Any],
) -> None:
    valid_rule["match"]["message"] = condition

    path = write_rule(tmp_path / "invalid.yml", valid_rule)

    with pytest.raises(RuleValidationError):
        load_rule(path)


@pytest.mark.parametrize(
    "field",
    ["category", "outcome", "source_port", "http_status_code"],
)
def test_contains_rejected_on_unsupported_field(
    tmp_path: Path,
    valid_rule: dict[str, Any],
    field: str,
) -> None:
    valid_rule["match"][field] = {"contains": "test"}

    path = write_rule(tmp_path / "invalid.yml", valid_rule)

    with pytest.raises(RuleValidationError):
        load_rule(path)


def test_load_followed_by_condition(
    tmp_path: Path,
    valid_rule: dict[str, Any],
) -> None:
    valid_rule["followed_by"] = {
        "dataset": "system.auth",
        "action": "ssh_login",
        "outcome": "success",
    }

    path = write_rule(tmp_path / "sequence.yml", valid_rule)

    assert load_rule(path) == valid_rule


@pytest.mark.parametrize(
    "condition",
    [
        {},
        None,
        "success",
        [],
        {"unknown_field": "value"},
        {"outcome": "accepted"},
        {"message": {"contains": ""}},
    ],
)
def test_invalid_followed_by_condition(
    tmp_path: Path,
    valid_rule: dict[str, Any],
    condition: Any,
) -> None:
    valid_rule["followed_by"] = condition

    path = write_rule(tmp_path / "invalid.yml", valid_rule)

    with pytest.raises(RuleValidationError):
        load_rule(path)


def test_load_distinct_by_condition(
    tmp_path: Path,
    valid_rule: dict[str, Any],
) -> None:
    valid_rule["threshold"]["distinct_by"] = "user_name"

    path = write_rule(tmp_path / "distinct.yml", valid_rule)

    assert load_rule(path) == valid_rule


@pytest.mark.parametrize(
    "field",
    [
        "",
        "unknown_field",
        "category",
        "type",
        None,
        123,
        ["user_name"],
    ],
)
def test_invalid_distinct_by_condition(
    tmp_path: Path,
    valid_rule: dict[str, Any],
    field: Any,
) -> None:
    valid_rule["threshold"]["distinct_by"] = field

    path = write_rule(tmp_path / "invalid.yml", valid_rule)

    with pytest.raises(RuleValidationError):
        load_rule(path)


def test_followed_by_and_distinct_by_are_mutually_exclusive(
    tmp_path: Path,
    valid_rule: dict[str, Any],
) -> None:
    valid_rule["followed_by"] = {"outcome": "success"}
    valid_rule["threshold"]["distinct_by"] = "user_name"

    path = write_rule(tmp_path / "invalid.yml", valid_rule)

    with pytest.raises(RuleValidationError):
        load_rule(path)


def test_load_rules_skips_invalid_extended_rule(
    tmp_path: Path,
    valid_rule: dict[str, Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    write_rule(tmp_path / "valid.yml", valid_rule)

    valid_rule["id"] = "SL-AUTH-INVALID"
    valid_rule["match"]["message"] = {"contains": ""}

    write_rule(tmp_path / "invalid.yml", valid_rule)

    with caplog.at_level(logging.WARNING):
        rules = load_rules(tmp_path)

    assert len(rules) == 1
    assert rules[0]["id"] == "SL-AUTH-001"
    assert "Rejected detection rule" in caplog.text
    assert "invalid.yml" in caplog.text


# ---------------------------------------------------------
# WEB RULE OPERATORS (ARG-41)
# ---------------------------------------------------------


def test_load_contains_any_condition(
    tmp_path: Path,
    valid_rule: dict[str, Any],
) -> None:
    valid_rule["match"]["user_agent"] = {
        "contains_any": ["nikto", "sqlmap"],
    }

    path = write_rule(tmp_path / "valid.yml", valid_rule)

    assert load_rule(path) == valid_rule


@pytest.mark.parametrize(
    "operand",
    [
        [],
        None,
        "nikto",
        [""],
        ["   "],
        [123],
        ["nikto", None],
        ["nikto", "nikto"],
    ],
)
def test_invalid_contains_any_condition(
    tmp_path: Path,
    valid_rule: dict[str, Any],
    operand: Any,
) -> None:
    valid_rule["match"]["user_agent"] = {
        "contains_any": operand,
    }

    path = write_rule(tmp_path / "invalid.yml", valid_rule)

    with pytest.raises(RuleValidationError):
        load_rule(path)


def test_load_match_any_condition(
    tmp_path: Path,
    valid_rule: dict[str, Any],
) -> None:
    valid_rule["match"] = {
        "dataset": "apache.access",
        "action": "http_request",
    }

    valid_rule["match_any"] = [
        {"user_agent": {"contains_any": ["nikto"]}},
        {"url_original": {"contains_any": ["../"]}},
    ]

    path = write_rule(tmp_path / "valid.yml", valid_rule)

    assert load_rule(path) == valid_rule


@pytest.mark.parametrize(
    "condition",
    [
        [],
        None,
        {},
        [{}],
        ["nikto"],
        [{"unknown_field": "value"}],
        [{"user_agent": {"contains_any": []}}],
    ],
)
def test_invalid_match_any_condition(
    tmp_path: Path,
    valid_rule: dict[str, Any],
    condition: Any,
) -> None:
    valid_rule["match_any"] = condition

    path = write_rule(tmp_path / "invalid.yml", valid_rule)

    with pytest.raises(RuleValidationError):
        load_rule(path)


def test_combined_string_operators_rejected(
    tmp_path: Path,
    valid_rule: dict[str, Any],
) -> None:
    valid_rule["match"]["user_agent"] = {
        "contains": "nikto",
        "contains_any": ["sqlmap"],
    }

    path = write_rule(tmp_path / "invalid.yml", valid_rule)

    with pytest.raises(RuleValidationError):
        load_rule(path)
