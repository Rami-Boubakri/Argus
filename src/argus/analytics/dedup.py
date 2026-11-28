"""Merge repeated alerts into one (alert deduplication, ARG-37).

A brute-force attack does not raise one alert, it raises one every few minutes for as
long as it lasts. Showing all of them buries the analyst, so repeats of the same thing
are merged into a single alert that says how many times it happened and when.

    rule alerts + anomaly alerts  ->  dedup_alerts()  ->  list[DedupResult]

Rules (agreed with the project plan, FR-DED-01..04):
    * "The same thing" = the same ``Alert.dedup_key`` (rule, source IP, user, host and
      detection type). Rule alerts and anomaly alerts are treated alike.
    * Time window: an alert joins a group when it starts less than ``window`` after
      the FIRST alert of that group (default 15 minutes, the same value as
      ``detection.dedup_minutes`` in argus.toml). The next
      alert after that starts a new group. The window is anchored on the first alert
      and never slides, so one long attack becomes a series of bounded groups.
    * The kept alert is the MOST SEVERE one of the group (ties: the earliest). The
      analyst sees the worst case, and its id, score, MITRE tag and description stay
      consistent with each other. Its events become the union of all the events.
    * The count, first_seen and last_seen travel next to the alert in a DedupResult.
      ``Alert`` itself is not changed (no schema change; the shared contract stays
      untouched, the same way Elastic keeps ``alert.suppression.*`` beside the alert).

Pure function, no clock and no randomness: the same alerts in any order give the same
results in the same order.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import datetime, timedelta

from argus.models.schema import Alert, Event

# Agreed window (FR-DED-01). Callers that read argus.toml pass
# timedelta(minutes=config.detection.dedup_minutes) instead.
DEFAULT_DEDUP_WINDOW = timedelta(minutes=15)


@dataclass(slots=True, frozen=True)
class DedupResult:
    """One alert after deduplication, with what was merged into it."""

    alert: Alert
    duplicate_count: int       # alerts merged INTO this one (0 = it was alone)
    first_seen: datetime       # earliest event time of the whole group
    last_seen: datetime        # latest event time of the whole group

    def __post_init__(self) -> None:
        if isinstance(self.duplicate_count, bool) or not isinstance(self.duplicate_count, int):
            raise ValueError(f"duplicate_count must be an integer, got {self.duplicate_count!r}")
        if self.duplicate_count < 0:
            raise ValueError(f"duplicate_count must not be negative, got {self.duplicate_count}")
        for name in ("first_seen", "last_seen"):
            stamp = getattr(self, name)
            if stamp.tzinfo is None:
                raise ValueError(f"{name} must be timezone-aware")
        if self.first_seen > self.last_seen:
            raise ValueError("first_seen must not be after last_seen")


def _arrival_order(alert: Alert) -> tuple[datetime, datetime, str]:
    """Order inside one key: when it started, when it ended, then id as the tie-breaker."""
    return alert.start, alert.end, alert.id


def _severity_order(alert: Alert) -> tuple[int, datetime, str]:
    """Most severe first (higher score), then earliest, then id. Used to pick the keeper."""
    return -alert.score, alert.start, alert.id


def _union_events(group: list[Alert]) -> list[Event]:
    """Every distinct event of the group (by event id), oldest first."""
    by_id: dict[str, Event] = {}
    for alert in group:
        for event in alert.events:
            by_id.setdefault(event.id, event)
    return sorted(by_id.values(), key=lambda e: (e.timestamp, e.id))


def _merge(group: list[Alert]) -> DedupResult:
    """Collapse one group into its most severe alert plus the counters."""
    keeper = min(group, key=_severity_order)
    first_seen = min(alert.start for alert in group)
    last_seen = max(alert.end for alert in group)
    if len(group) == 1:
        return DedupResult(keeper, 0, first_seen, last_seen)
    merged = replace(keeper, events=_union_events(group))
    return DedupResult(merged, len(group) - 1, first_seen, last_seen)


def dedup_alerts(
    alerts: Iterable[Alert],
    window: timedelta = DEFAULT_DEDUP_WINDOW,
) -> list[DedupResult]:
    """Merge repeated alerts. ``window`` is a positive ``timedelta``.

    Returns one DedupResult per group, ordered by first_seen, then dedup_key, then
    alert id. An empty input gives an empty list. Raises ``ValueError`` when the
    window is not longer than zero (and ``TypeError`` when it is not a timedelta).
    """
    if not isinstance(window, timedelta):
        raise TypeError(f"window must be a timedelta, got {window!r}")
    if window <= timedelta(0):
        raise ValueError(f"window must be longer than zero, got {window!r}")

    by_key: dict[str, list[Alert]] = {}
    for alert in alerts:
        by_key.setdefault(alert.dedup_key, []).append(alert)

    results: list[DedupResult] = []
    for group in by_key.values():
        group.sort(key=_arrival_order)
        current = [group[0]]
        anchor = group[0].start
        for alert in group[1:]:
            if alert.start - anchor < window:
                current.append(alert)
            else:
                results.append(_merge(current))
                current, anchor = [alert], alert.start
        results.append(_merge(current))

    results.sort(key=lambda r: (r.first_seen, r.alert.dedup_key, r.alert.id))
    return results
