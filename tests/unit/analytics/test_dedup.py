"""Unit tests for argus.analytics.dedup."""

from __future__ import annotations

import dataclasses
import random
import uuid
from datetime import UTC, datetime, timedelta

import pandas as pd
import pytest

from argus.analytics.alert_builder import build_anomaly_alerts
from argus.analytics.dedup import DEFAULT_DEDUP_WINDOW, DedupResult, dedup_alerts
from argus.models.schema import Alert, DetectionType, Event, MitreTechnique

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
ATTACKER = "203.0.113.66"
BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")
SCANNING = MitreTechnique("TA0043", "Reconnaissance", "T1595", "Active Scanning")


# --- helpers -----------------------------------------------------------------------
def make_event(minutes: float, ip: str | None = ATTACKER, name: str | None = None) -> Event:
    """One auth event `minutes` after T0 (a stable id when `name` is given)."""
    return Event(
        timestamp=T0 + timedelta(minutes=minutes),
        dataset="system.auth",
        action="ssh_login",
        original=f"raw +{minutes}",
        source_ip=ip,
        id=name or str(uuid.uuid4()),
    )


def make_alert(
    minutes: float = 0,
    *,
    rule_id: str = "R-SSH-BRUTE",
    ip: str | None = ATTACKER,
    score: int = 60,
    user: str | None = None,
    host: str | None = None,
    kind: DetectionType = DetectionType.RULE,
    mitre: MitreTechnique | None = BRUTE_FORCE,
    events: list[Event] | None = None,
    alert_id: str | None = None,
) -> Alert:
    """An alert whose single event happens `minutes` after T0."""
    return Alert(
        rule_id=rule_id,
        rule_name=rule_id,
        rule_description="test",
        ruleset="argus-auth",
        mitre=mitre,
        score=score,
        events=events if events is not None else [make_event(minutes, ip)],
        detection_type=kind,
        timestamp=T0 + timedelta(minutes=minutes),
        source_ip=ip,
        user_name=user,
        host_hostname=host,
        id=alert_id or str(uuid.uuid4()),
    )


# --- DedupResult -------------------------------------------------------------------
def test_result_holds_its_fields() -> None:
    alert = make_alert()
    result = DedupResult(alert, 2, T0, T0 + timedelta(minutes=3))
    assert result.alert is alert
    assert result.duplicate_count == 2
    with pytest.raises(dataclasses.FrozenInstanceError):
        result.duplicate_count = 5  # type: ignore[misc]


@pytest.mark.parametrize("count", [-1, 1.5, "2", True, None])
def test_result_rejects_a_bad_count(count: object) -> None:
    with pytest.raises(ValueError, match="duplicate_count"):
        DedupResult(make_alert(), count, T0, T0)  # type: ignore[arg-type]


def test_result_rejects_naive_times() -> None:
    naive = datetime(2026, 11, 1, 8, 0)
    with pytest.raises(ValueError, match="first_seen must be timezone-aware"):
        DedupResult(make_alert(), 0, naive, T0)
    with pytest.raises(ValueError, match="last_seen must be timezone-aware"):
        DedupResult(make_alert(), 0, T0, naive)


def test_result_rejects_reversed_times() -> None:
    with pytest.raises(ValueError, match="must not be after"):
        DedupResult(make_alert(), 0, T0 + timedelta(minutes=1), T0)


# --- basic behaviour ---------------------------------------------------------------
def test_empty_input_gives_an_empty_list() -> None:
    assert dedup_alerts([]) == []


def test_a_single_alert_is_returned_untouched() -> None:
    alert = make_alert(5)
    [result] = dedup_alerts([alert])
    assert result.alert is alert
    assert result.duplicate_count == 0
    assert result.first_seen == alert.start
    assert result.last_seen == alert.end


def test_accepts_any_iterable() -> None:
    results = dedup_alerts(make_alert(m) for m in (0, 5))
    assert len(results) == 1


def test_two_alerts_10_minutes_apart_merge() -> None:
    [result] = dedup_alerts([make_alert(0), make_alert(10)])
    assert result.duplicate_count == 1
    assert result.first_seen == T0
    assert result.last_seen == T0 + timedelta(minutes=10)


def test_two_alerts_20_minutes_apart_stay_two() -> None:
    results = dedup_alerts([make_alert(0), make_alert(20)])
    assert [r.duplicate_count for r in results] == [0, 0]


def test_exactly_one_window_apart_starts_a_new_group() -> None:
    assert len(dedup_alerts([make_alert(0), make_alert(15)])) == 2
    assert len(dedup_alerts([make_alert(0), make_alert(14.99)])) == 1


def test_the_window_is_anchored_on_the_first_alert_and_never_slides() -> None:
    # 0, 10 and 20: 20 is within 15 of 10 but not of 0, so it starts a new group.
    results = dedup_alerts([make_alert(0), make_alert(10), make_alert(20)])
    assert [r.duplicate_count for r in results] == [1, 0]
    assert results[0].last_seen == T0 + timedelta(minutes=10)
    assert results[1].first_seen == T0 + timedelta(minutes=20)


def test_a_long_attack_becomes_bounded_groups() -> None:
    alerts = [make_alert(m) for m in range(0, 60, 5)]  # 12 alerts, one every 5 minutes
    results = dedup_alerts(alerts)
    assert [r.duplicate_count for r in results] == [2, 2, 2, 2]  # 0-10, 15-25, 30-40, 45-55
    assert sum(r.duplicate_count + 1 for r in results) == 12


# --- what makes two alerts "the same" ----------------------------------------------
@pytest.mark.parametrize(
    "other",
    [
        {"rule_id": "R-OTHER"},
        {"ip": "198.51.100.7"},
        {"user": "root"},
        {"host": "srv-02"},
        {"kind": DetectionType.ANOMALY, "mitre": None},
    ],
    ids=["rule", "ip", "user", "host", "detection_type"],
)
def test_different_identity_is_never_merged(other: dict[str, object]) -> None:
    results = dedup_alerts([make_alert(0), make_alert(1, **other)])  # type: ignore[arg-type]
    assert len(results) == 2


def test_rule_and_anomaly_alerts_are_both_supported() -> None:
    rule = [make_alert(0), make_alert(5)]
    anomaly = [
        make_alert(0, rule_id="AN-ZSCORE", kind=DetectionType.ANOMALY, mitre=None),
        make_alert(5, rule_id="AN-ZSCORE", kind=DetectionType.ANOMALY, mitre=None),
    ]
    results = dedup_alerts(rule + anomaly)
    assert sorted(r.alert.rule_id for r in results) == ["AN-ZSCORE", "R-SSH-BRUTE"]
    assert all(r.duplicate_count == 1 for r in results)


def test_alerts_without_an_ip_still_group_by_the_rest_of_the_key() -> None:
    [result] = dedup_alerts([make_alert(0, ip=None), make_alert(1, ip=None)])
    assert result.duplicate_count == 1


# --- which alert is kept, and what is merged ---------------------------------------
def test_the_most_severe_alert_is_kept() -> None:
    low = make_alert(0, score=40, mitre=BRUTE_FORCE)
    high = make_alert(5, score=95, mitre=SCANNING)
    mid = make_alert(10, score=60)
    [result] = dedup_alerts([low, high, mid])
    assert result.alert.id == high.id
    assert result.alert.score == 95
    assert result.alert.mitre == SCANNING
    assert result.duplicate_count == 2


def test_equal_scores_keep_the_earliest() -> None:
    first = make_alert(0, score=70)
    later = make_alert(5, score=70)
    [result] = dedup_alerts([later, first])
    assert result.alert.id == first.id


def test_equal_score_and_start_break_ties_by_id() -> None:
    a = make_alert(0, score=70, alert_id="aaa")
    b = make_alert(0, score=70, alert_id="bbb")
    [result] = dedup_alerts([b, a])
    assert result.alert.id == "aaa"


def test_events_are_the_union_without_repeats() -> None:
    shared = make_event(2, name="shared")
    one = make_alert(0, events=[make_event(0, name="e0"), shared])
    two = make_alert(5, events=[shared, make_event(5, name="e5")])
    [result] = dedup_alerts([two, one])
    assert [e.id for e in result.alert.events] == ["e0", "shared", "e5"]
    assert result.alert.event_count == 3
    assert result.alert.start == T0
    assert result.alert.end == T0 + timedelta(minutes=5)


def test_merging_does_not_modify_the_input_alerts() -> None:
    one, two = make_alert(0), make_alert(5)
    dedup_alerts([one, two])
    assert one.event_count == 1
    assert two.event_count == 1


def test_first_and_last_seen_span_the_whole_group() -> None:
    wide = make_alert(0, events=[make_event(0), make_event(4)])
    late = make_alert(9, events=[make_event(9), make_event(12)])
    [result] = dedup_alerts([wide, late])
    assert result.first_seen == T0
    assert result.last_seen == T0 + timedelta(minutes=12)


# --- window argument ---------------------------------------------------------------
def test_default_window_is_15_minutes() -> None:
    assert timedelta(minutes=15) == DEFAULT_DEDUP_WINDOW
    assert len(dedup_alerts([make_alert(0), make_alert(14)])) == 1
    assert len(dedup_alerts([make_alert(0), make_alert(16)])) == 2


def test_window_comes_from_a_timedelta() -> None:
    alerts = [make_alert(0), make_alert(10)]
    assert len(dedup_alerts(alerts, window=timedelta(minutes=5))) == 2
    assert len(dedup_alerts(alerts, window=timedelta(minutes=11))) == 1
    assert len(dedup_alerts(alerts, window=timedelta(hours=1))) == 1


def test_window_can_come_from_the_config_value() -> None:
    dedup_minutes = 30  # what load_config() returns as detection.dedup_minutes
    alerts = [make_alert(0), make_alert(20)]
    assert len(dedup_alerts(alerts, window=timedelta(minutes=dedup_minutes))) == 1


@pytest.mark.parametrize("bad", [timedelta(0), timedelta(minutes=-5)])
def test_a_non_positive_window_is_rejected(bad: timedelta) -> None:
    with pytest.raises(ValueError, match="longer than zero"):
        dedup_alerts([make_alert()], window=bad)


@pytest.mark.parametrize("bad", [15, "15min", None])
def test_a_window_must_be_a_timedelta(bad: object) -> None:
    with pytest.raises(TypeError, match="timedelta"):
        dedup_alerts([make_alert()], window=bad)  # type: ignore[arg-type]


def test_a_bad_window_is_rejected_even_without_alerts() -> None:
    with pytest.raises(ValueError, match="longer than zero"):
        dedup_alerts([], window=timedelta(0))


# --- ordering and determinism ------------------------------------------------------
def test_output_is_ordered_by_first_seen_then_key() -> None:
    late = make_alert(30, rule_id="R-LATE")
    early = make_alert(0, rule_id="R-EARLY")
    results = dedup_alerts([late, early])
    assert [r.alert.rule_id for r in results] == ["R-EARLY", "R-LATE"]


def test_same_start_orders_by_dedup_key() -> None:
    a = make_alert(0, rule_id="R-A")
    b = make_alert(0, rule_id="R-B")
    results = dedup_alerts([a, b])
    assert [r.alert.dedup_key for r in results] == sorted([a.dedup_key, b.dedup_key])


def test_input_order_does_not_change_the_result() -> None:
    alerts = [make_alert(m, rule_id=f"R-{m % 3}", score=40 + m) for m in range(0, 50, 3)]
    expected = [(r.alert.id, r.duplicate_count, r.first_seen) for r in dedup_alerts(alerts)]
    rng = random.Random(7)  # noqa: S311  (a test shuffle, not security)
    for _ in range(5):
        shuffled = alerts[:]
        rng.shuffle(shuffled)
        got = [(r.alert.id, r.duplicate_count, r.first_seen) for r in dedup_alerts(shuffled)]
        assert got == expected


def test_running_twice_gives_the_same_result() -> None:
    alerts = [make_alert(0), make_alert(5), make_alert(40)]
    assert dedup_alerts(alerts) == dedup_alerts(alerts)


# --- with real anomaly alerts from the builder -------------------------------------
def test_anomaly_alerts_from_consecutive_windows_merge() -> None:
    events = [make_event(m) for m in (1, 2, 6, 7, 11, 12)]
    hits = pd.DataFrame(
        [
            {
                "source_ip": ATTACKER,
                "window_start": pd.Timestamp(T0) + pd.Timedelta(minutes=m),
                "z_max": 8.0,
                "top_feature": "failed_count",
                "risk_score": score,
                "failed_count": 150,
                "success_count": 0,
                "distinct_users": 8,
                "failure_ratio": 1.0,
            }
            for m, score in ((0, 80), (5, 95), (10, 85))
        ]
    )
    alerts = build_anomaly_alerts(hits, events, "AN-ZSCORE", mitre={"failed_count": BRUTE_FORCE})
    assert len(alerts) == 3
    [result] = dedup_alerts(alerts)
    assert result.duplicate_count == 2
    assert result.alert.score == 95
    assert result.alert.event_count == 6
    assert result.alert.mitre == BRUTE_FORCE
    assert result.first_seen == T0 + timedelta(minutes=1)
    assert result.last_seen == T0 + timedelta(minutes=12)
