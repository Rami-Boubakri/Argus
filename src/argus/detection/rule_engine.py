"""Evaluate validated detection rules against normalized ARGUS events."""

from __future__ import annotations

import logging
from collections import defaultdict, deque
from datetime import UTC, timedelta
from typing import Any

from argus.models.schema import Alert, DetectionType, Event, MitreTechnique

logger = logging.getLogger(__name__)


def matches_event(event: Event, conditions: dict[str, Any]) -> bool:
    """Return whether an event satisfies every rule match condition."""
    for field_name, expected in conditions.items():
        actual = getattr(event, field_name, None)

        if actual is None:
            return False

        if isinstance(expected, dict):
            if not isinstance(actual, str):
                return False

            if set(expected) == {"contains_any"}:
                substrings = expected["contains_any"]
                if (
                    not isinstance(substrings, list)
                    or not substrings
                    or not all(isinstance(value, str) and value.strip() for value in substrings)
                ):
                    return False
                if not any(value.casefold() in actual.casefold() for value in substrings):
                    return False
            elif set(expected) == {"contains"}:
                substring = expected["contains"]
                if (
                    not isinstance(substring, str)
                    or not substring.strip()
                    or substring not in actual
                ):
                    return False
            else:
                return False

        elif actual != expected:
            return False

    return True


def get_group_key(
    event: Event,
    group_by: list[str],
) -> tuple[Any, ...] | None:
    """Build a grouping key, skipping events with missing group fields."""
    values = tuple(getattr(event, field_name, None) for field_name in group_by)

    if any(value is None or value == "" for value in values):
        return None

    return values


def _common_entity(
    events: list[Event],
    field_name: str,
) -> str | None:
    """Return an entity only when all contributing events share it."""
    values = {getattr(event, field_name) for event in events}

    if len(values) != 1:
        return None

    value = next(iter(values))

    return value if isinstance(value, str) and value else None


def build_alert(
    rule: dict[str, Any],
    events: list[Event],
) -> Alert:
    """Build a rule alert using the centralized ARGUS schema."""
    mitre = MitreTechnique(**rule["mitre"])

    return Alert(
        rule_id=rule["id"],
        rule_name=rule["name"],
        rule_description=rule["description"],
        ruleset=rule["ruleset"],
        mitre=mitre,
        score=rule["score"],
        events=list(events),
        detection_type=DetectionType.RULE,
        timestamp=max(event.timestamp.astimezone(UTC) for event in events),
        source_ip=_common_entity(events, "source_ip"),
        user_name=_common_entity(events, "user_name"),
        host_hostname=_common_entity(events, "host_hostname"),
    )


def _window_count(
    window: deque[Event],
    distinct_by: str | None,
) -> int:
    """Count events or distinct nonempty field values in a window."""
    if distinct_by is None:
        return len(window)

    values = {getattr(event, distinct_by, None) for event in window}

    values.discard(None)
    values.discard("")

    return len(values)


def evaluate_rule(
    events: list[Event],
    rule: dict[str, Any],
) -> list[Alert]:
    """Evaluate one validated rule using per-group sliding windows."""
    threshold = rule["threshold"]
    required_count: int = threshold["count"]
    window_duration = timedelta(seconds=threshold["window_seconds"])
    group_by: list[str] = threshold["group_by"]
    distinct_by: str | None = threshold.get("distinct_by")
    followed_by: dict[str, Any] | None = rule.get("followed_by")

    windows: dict[tuple[Any, ...], deque[Event]] = defaultdict(deque)
    alerts: list[Alert] = []

    ordered_events = sorted(
        events,
        key=lambda event: event.timestamp.astimezone(UTC),
    )

    for event in ordered_events:
        primary_match = matches_event(event, rule["match"])
        if primary_match and "match_any" in rule:
            primary_match = any(
                matches_event(event, conditions) for conditions in rule["match_any"]
            )
        secondary_match = followed_by is not None and matches_event(event, followed_by)

        if not primary_match and not secondary_match:
            continue

        group_key = get_group_key(event, group_by)

        if group_key is None:
            continue

        window = windows[group_key]
        current_time = event.timestamp.astimezone(UTC)

        # Remove events outside the sliding time window.
        while window and (current_time - window[0].timestamp.astimezone(UTC) > window_duration):
            window.popleft()

        # Evaluate the second stage of a sequential rule.
        if secondary_match:
            if len(window) >= required_count:
                alert = build_alert(rule, [*window, event])
                alerts.append(alert)

                logger.info(
                    "Rule %s triggered with %d contributing events",
                    rule["id"],
                    alert.event_count,
                )

                # Consume the matched sequence to prevent duplicate alerts.
                window.clear()

            continue

        # Ignore missing distinct values.
        if distinct_by is not None:
            value = getattr(event, distinct_by, None)

            if value is None or value == "":
                continue

        previous_count = _window_count(window, distinct_by)
        window.append(event)

        # Sequential rules wait for a matching second-stage event.
        if followed_by is not None:
            continue

        current_count = _window_count(window, distinct_by)

        # Trigger when the group crosses the configured threshold.
        if previous_count < required_count <= current_count:
            alert = build_alert(rule, list(window))
            alerts.append(alert)

            logger.info(
                "Rule %s triggered with %d contributing events",
                rule["id"],
                alert.event_count,
            )

    return alerts


def evaluate_rules(
    events: list[Event],
    rules: list[dict[str, Any]],
) -> list[Alert]:
    """Evaluate validated rules and return their alerts chronologically."""
    alerts: list[Alert] = []

    for rule in rules:
        alerts.extend(evaluate_rule(events, rule))

    return sorted(alerts, key=lambda alert: alert.timestamp)
