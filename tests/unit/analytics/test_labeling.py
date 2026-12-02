"""Unit tests for argus.analytics.labeling."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pandas as pd
import pytest

from argus.analytics import labeling
from argus.analytics.features import AUTH_FEATURES, auth_features, events_to_frame
from argus.analytics.labeling import (
    ChronologicalSplit,
    ClassBalance,
    TimePeriod,
    build_training_set,
    chronological_split,
    class_balance,
    clean_labels,
    is_attack,
    label_windows,
    load_labels,
)

T0 = pd.Timestamp("2026-11-01T12:00:00Z")
BRUTE_IP = "203.0.113.66"
HEADER = "source_ip,start_utc,end_utc,attack_type,tool\n"


def minutes(n: float) -> pd.Timedelta:
    return pd.Timedelta(minutes=n)


def make_windows(rows: list[tuple[str, pd.Timestamp]]) -> pd.DataFrame:
    """Hand-made auth windows: (source_ip, window_start) plus one feature column."""
    return pd.DataFrame(
        {
            "source_ip": [ip for ip, _ in rows],
            "window_start": [start for _, start in rows],
            "failed_count": list(range(len(rows))),
        }
    )


def make_labels(rows: list[tuple[str | None, str, str]]) -> pd.DataFrame:
    """Hand-made labels.csv rows: (source_ip, start_utc, end_utc)."""
    return pd.DataFrame(rows, columns=["source_ip", "start_utc", "end_utc"])


def labelled(n: int, attack_at: set[int] | None = None, ip: str = "10.0.0.1") -> pd.DataFrame:
    """n consecutive 5-minute windows of one IP, already carrying a label column."""
    attack_at = attack_at or set()
    frame = make_windows([(ip, T0 + minutes(5 * i)) for i in range(n)])
    frame[labeling.LABEL_COLUMN] = [1 if i in attack_at else 0 for i in range(n)]
    return frame


# --- clean_labels --------------------------------------------------------------------------
def test_clean_labels_parses_utc_timestamps_and_keeps_text_columns() -> None:
    raw = pd.DataFrame(
        {
            "source_ip": [" 203.0.113.66 "],
            "start_utc": ["2026-11-01T12:10:02.095400+00:00"],
            "end_utc": ["2026-11-01T12:20:00+00:00"],
            "attack_type": ["ssh_bruteforce"],
            "tool": ["hydra"],
        }
    )
    out = clean_labels(raw)
    assert list(out.columns) == list(labeling.LABEL_COLUMNS)
    assert out.loc[0, "source_ip"] == BRUTE_IP
    assert out.loc[0, "start_utc"] == pd.Timestamp("2026-11-01T12:10:02.095400Z")
    assert str(out["start_utc"].dt.tz) == "UTC"
    assert out.loc[0, "attack_type"] == "ssh_bruteforce"
    assert out.loc[0, "tool"] == "hydra"


def test_clean_labels_reads_naive_times_as_utc_and_converts_offsets() -> None:
    out = clean_labels(
        make_labels(
            [
                ("10.0.0.1", "2026-11-01 12:00:00", "2026-11-01 12:05:00"),
                ("10.0.0.2", "2026-11-01T14:00:00+02:00", "2026-11-01T14:05:00+02:00"),
            ]
        )
    )
    assert out.loc[0, "start_utc"] == pd.Timestamp("2026-11-01T12:00Z")
    assert out.loc[1, "start_utc"] == pd.Timestamp("2026-11-01T12:00Z")


def test_clean_labels_optional_columns_default_to_empty_text() -> None:
    out = clean_labels(make_labels([("10.0.0.1", "2026-11-01T12:00Z", "2026-11-01T12:05Z")]))
    assert out.loc[0, "attack_type"] == ""
    assert out.loc[0, "tool"] == ""


def test_clean_labels_missing_optional_text_becomes_empty() -> None:
    raw = make_labels([("10.0.0.1", "2026-11-01T12:00Z", "2026-11-01T12:05Z")])
    raw["attack_type"] = [None]
    raw["tool"] = ["  nikto "]
    out = clean_labels(raw)
    assert out.loc[0, "attack_type"] == ""
    assert out.loc[0, "tool"] == "nikto"


def test_clean_labels_accepts_a_single_moment() -> None:
    out = clean_labels(make_labels([("10.0.0.1", "2026-11-01T12:00Z", "2026-11-01T12:00Z")]))
    assert len(out) == 1


def test_clean_labels_requires_the_matching_columns() -> None:
    with pytest.raises(ValueError, match=r"missing required column\(s\): start_utc, end_utc"):
        clean_labels(pd.DataFrame({"source_ip": ["10.0.0.1"]}))


def test_clean_labels_skips_unusable_rows_and_says_why(caplog: pytest.LogCaptureFixture) -> None:
    raw = make_labels(
        [
            ("10.0.0.1", "2026-11-01T12:00Z", "2026-11-01T12:05Z"),  # good
            ("", "2026-11-01T12:00Z", "2026-11-01T12:05Z"),  # no IP
            ("10.0.0.3", "not a time", "2026-11-01T12:05Z"),  # bad start
            ("10.0.0.4", "2026-11-01T12:00Z", ""),  # no end
            ("10.0.0.5", "2026-11-01T12:10Z", "2026-11-01T12:05Z"),  # end before start
            (None, "2026-11-01T12:00Z", "2026-11-01T12:05Z"),  # missing IP
        ]
    )
    with caplog.at_level(logging.WARNING):
        out = clean_labels(raw)
    assert list(out["source_ip"]) == ["10.0.0.1"]
    assert "Skipping label row 1: source_ip is empty" in caplog.text
    assert "Skipping label row 2: start_utc is not a valid timestamp" in caplog.text
    assert "Skipping label row 3: end_utc is not a valid timestamp" in caplog.text
    assert "Skipping label row 4: end_utc is before start_utc" in caplog.text
    assert "Skipping label row 5: source_ip is empty" in caplog.text


def test_clean_labels_of_nothing_is_an_empty_typed_table() -> None:
    out = clean_labels(make_labels([]))
    assert out.empty
    assert list(out.columns) == list(labeling.LABEL_COLUMNS)


# --- load_labels ---------------------------------------------------------------------------
def test_load_labels_reads_the_lab_format(tmp_path: Path) -> None:
    csv_file = tmp_path / "labels.csv"
    csv_file.write_text(
        HEADER + "203.0.113.66,2026-11-01T12:10:02.095400+00:00,2026-11-01T12:20:00.203875+00:00,"
        "ssh_bruteforce,hydra\n"
        "198.51.100.23,2026-11-01T13:20:00.060688+00:00,2026-11-01T13:25:00.014772+00:00,"
        "web_scan,nikto\n",
        encoding="utf-8",
    )
    out = load_labels(csv_file)
    assert list(out["source_ip"]) == [BRUTE_IP, "198.51.100.23"]
    assert list(out["tool"]) == ["hydra", "nikto"]
    assert out.loc[1, "end_utc"] == pd.Timestamp("2026-11-01T13:25:00.014772Z")


def test_load_labels_header_only_gives_no_labels(tmp_path: Path) -> None:
    csv_file = tmp_path / "labels.csv"
    csv_file.write_text(HEADER, encoding="utf-8")
    assert load_labels(csv_file).empty


def test_load_labels_skips_malformed_lines_with_their_line_number(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    csv_file = tmp_path / "labels.csv"
    csv_file.write_text(
        HEADER
        + "10.0.0.1,2026-11-01T12:00Z,2026-11-01T12:05Z,a,b\n"  # line 2: good
        + "10.0.0.2,2026-11-01T12:00Z,2026-11-01T12:05Z,a,b,extra\n"  # line 3: too many fields
        + "10.0.0.3,2026-11-01T12:00Z\n"  # line 4: too few fields
        + "\n"  # blank lines are ignored
        + "10.0.0.5,2026-11-01T12:00Z,2026-11-01T12:05Z\n",  # line 6: optional columns absent
        encoding="utf-8",
    )
    with caplog.at_level(logging.WARNING):
        out = load_labels(csv_file)
    assert list(out["source_ip"]) == ["10.0.0.1", "10.0.0.5"]
    assert "Skipping label line 3: more fields than the header" in caplog.text
    assert "Skipping label row 4: end_utc is not a valid timestamp" in caplog.text


def test_load_labels_without_the_required_columns_fails(tmp_path: Path) -> None:
    csv_file = tmp_path / "labels.csv"
    csv_file.write_text("ip,from,to\n10.0.0.1,a,b\n", encoding="utf-8")
    with pytest.raises(ValueError, match="missing required column"):
        load_labels(csv_file)


def test_load_labels_of_an_empty_file_fails(tmp_path: Path) -> None:
    csv_file = tmp_path / "labels.csv"
    csv_file.write_text("", encoding="utf-8")
    with pytest.raises(ValueError, match="missing required column"):
        load_labels(csv_file)


def test_load_labels_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_labels(tmp_path / "nope.csv")


# --- window size ---------------------------------------------------------------------------
@pytest.mark.parametrize("bad", ["abc", "0min", "-5min", "NaT"])
def test_invalid_window_sizes_are_rejected(bad: str) -> None:
    with pytest.raises(ValueError, match="window size"):
        is_attack(make_windows([]), make_labels([]), bad)


# --- is_attack: the matching rule (FR-ANA-17 / FR-EVAL-04) ---------------------------------
ATTACK_LABELS = make_labels([(BRUTE_IP, "2026-11-01T12:10:02Z", "2026-11-01T12:20:00Z")])


def attack_flags(rows: list[tuple[str, pd.Timestamp]], window: str = "5min") -> list[bool]:
    labels = clean_labels(ATTACK_LABELS)
    return [bool(x) for x in is_attack(make_windows(rows), labels, window)]


def test_window_with_same_ip_and_overlapping_time_is_attack() -> None:
    rows = [(BRUTE_IP, T0 + minutes(m)) for m in (5, 10, 15)]  # 12:05, 12:10, 12:15
    # 12:05-12:10 ends before the attack starts (12:10:02) -> normal; the others overlap
    assert attack_flags(rows) == [False, True, True]


def test_window_with_other_ip_is_normal_even_during_the_attack() -> None:
    assert attack_flags([("10.0.0.1", T0 + minutes(10)), (BRUTE_IP, T0 + minutes(10))]) == [
        False,
        True,
    ]


def test_window_that_ends_exactly_when_the_attack_starts_is_normal() -> None:
    labels = clean_labels(make_labels([("10.0.0.1", "2026-11-01T12:05:00Z", "2026-11-01T12:09Z")]))
    windows = make_windows([("10.0.0.1", T0)])  # span [12:00, 12:05) touches 12:05:00 only
    assert not is_attack(windows, labels).any()


def test_window_that_starts_exactly_when_the_attack_ends_is_attack() -> None:
    # The last attack event at 12:20:00 sits in the window that starts at 12:20:00.
    rows = [(BRUTE_IP, T0 + minutes(20)), (BRUTE_IP, T0 + minutes(20) + pd.Timedelta(seconds=1))]
    assert attack_flags(rows) == [True, False]


def test_label_inside_one_window_and_label_of_a_single_moment_match() -> None:
    labels = clean_labels(
        make_labels(
            [
                ("10.0.0.1", "2026-11-01T12:01Z", "2026-11-01T12:02Z"),
                ("10.0.0.2", "2026-11-01T12:03Z", "2026-11-01T12:03Z"),
            ]
        )
    )
    windows = make_windows([("10.0.0.1", T0), ("10.0.0.2", T0)])
    assert list(is_attack(windows, labels)) == [True, True]


def test_several_labels_and_a_custom_window_size() -> None:
    labels = clean_labels(
        make_labels(
            [
                ("10.0.0.1", "2026-11-01T12:00Z", "2026-11-01T12:01Z"),
                ("10.0.0.2", "2026-11-01T12:16Z", "2026-11-01T12:17Z"),
            ]
        )
    )
    windows = make_windows([("10.0.0.1", T0), ("10.0.0.2", T0 + minutes(10))])
    assert list(is_attack(windows, labels, "5min")) == [
        True,
        False,
    ]  # 12:10-12:15 ends before 12:16
    assert list(is_attack(windows, labels, pd.Timedelta(minutes=10))) == [True, True]


def test_is_attack_keeps_the_index_and_reads_naive_times_as_utc() -> None:
    windows = make_windows([(BRUTE_IP, pd.Timestamp("2026-11-01T12:10:00"))])  # no zone
    windows.index = pd.Index([42])
    out = is_attack(windows, clean_labels(ATTACK_LABELS))
    assert list(out.index) == [42]
    assert bool(out.loc[42])


def test_is_attack_with_no_windows_or_no_labels() -> None:
    assert is_attack(make_windows([]), clean_labels(ATTACK_LABELS)).empty
    windows = make_windows([(BRUTE_IP, T0 + minutes(10))])
    assert not is_attack(windows, clean_labels(make_labels([]))).any()


# --- label_windows -------------------------------------------------------------------------
def test_label_windows_adds_a_zero_one_integer_column() -> None:
    windows = make_windows([(BRUTE_IP, T0 + minutes(10)), ("10.0.0.1", T0 + minutes(10))])
    out = label_windows(windows, ATTACK_LABELS)
    assert list(out["label"]) == [1, 0]
    assert str(out["label"].dtype).startswith("int")
    assert list(out["failed_count"]) == [0, 1]  # features untouched, order kept


def test_label_windows_does_not_modify_its_inputs() -> None:
    windows = make_windows([(BRUTE_IP, T0 + minutes(10))])
    labels = ATTACK_LABELS.copy()
    label_windows(windows, labels)
    assert "label" not in windows.columns
    assert labels.equals(ATTACK_LABELS)


def test_label_windows_without_labels_marks_everything_normal(
    caplog: pytest.LogCaptureFixture,
) -> None:
    windows = make_windows([(BRUTE_IP, T0 + minutes(10))])
    with caplog.at_level(logging.WARNING):
        out = label_windows(windows, make_labels([]))
    assert list(out["label"]) == [0]
    assert "No usable labels" in caplog.text


def test_label_windows_with_no_windows_returns_an_empty_labelled_table() -> None:
    out = label_windows(make_windows([]), ATTACK_LABELS)
    assert out.empty
    assert "label" in out.columns


def test_label_windows_skips_windows_it_cannot_place(caplog: pytest.LogCaptureFixture) -> None:
    windows = make_windows(
        [(BRUTE_IP, T0 + minutes(10)), (BRUTE_IP, pd.NaT), (None, T0)]  # type: ignore[list-item]
    )
    with caplog.at_level(logging.WARNING):
        out = label_windows(windows, ATTACK_LABELS)
    assert len(out) == 1
    assert "Skipping 2 window(s)" in caplog.text


def test_label_windows_needs_the_feature_table_columns() -> None:
    with pytest.raises(ValueError, match=r"windows are missing required column\(s\): source_ip"):
        label_windows(pd.DataFrame({"window_start": [T0]}), ATTACK_LABELS)


def test_label_windows_rejects_labels_without_the_required_columns() -> None:
    with pytest.raises(ValueError, match="labels are missing"):
        label_windows(make_windows([]), pd.DataFrame({"source_ip": []}))


def test_label_windows_works_on_real_feature_windows() -> None:
    """End to end with features.py: failed logins from the attacker during the attack."""
    records = [
        {
            "@timestamp": f"2026-11-01T12:{10 + i // 6:02d}:{(i % 6) * 10:02d}Z",
            "event": {"dataset": "system.auth", "outcome": "failure"},
            "source": {"ip": BRUTE_IP},
            "user": {"name": "root"},
        }
        for i in range(30)
    ] + [
        {
            "@timestamp": "2026-11-01T12:10:30Z",
            "event": {"dataset": "system.auth", "outcome": "success"},
            "source": {"ip": "10.0.0.1"},
            "user": {"name": "alice"},
        }
    ]
    windows = auth_features(events_to_frame(records))
    out = label_windows(windows, ATTACK_LABELS)
    by_ip = out.groupby("source_ip")["label"].max()
    assert by_ip[BRUTE_IP] == 1
    assert by_ip["10.0.0.1"] == 0
    assert set(AUTH_FEATURES) <= set(out.columns)


# --- class_balance -------------------------------------------------------------------------
def test_class_balance_counts_both_classes() -> None:
    balance = class_balance(labelled(5, {1, 3}))
    assert balance == ClassBalance(normal=3, attack=2)
    assert balance.total == 5
    assert balance.has_both_classes
    assert balance.to_dict() == {"normal": 3, "attack": 2}


def test_class_balance_single_class_is_not_trainable() -> None:
    assert not ClassBalance(normal=4, attack=0).has_both_classes
    assert not ClassBalance(normal=0, attack=4).has_both_classes
    assert class_balance(labelled(0)).total == 0


def test_class_balance_needs_the_label_column() -> None:
    with pytest.raises(ValueError, match="no 'label' column"):
        class_balance(make_windows([]))


# --- chronological_split -------------------------------------------------------------------
def test_split_takes_the_earliest_70_percent_for_training() -> None:
    split = chronological_split(labelled(10, {8}))
    assert len(split.train) == 7
    assert len(split.test) == 3
    assert split.boundary == T0 + minutes(35)
    assert split.train["window_start"].max() < split.test["window_start"].min()


def test_split_never_lets_a_training_window_start_after_the_first_test_window() -> None:
    split = chronological_split(labelled(37, {5, 30}), train_fraction=0.6)
    first_test = split.test["window_start"].min()
    assert (split.train["window_start"] <= first_test).all()
    assert (split.train["window_start"] < split.boundary).all()
    assert (split.test["window_start"] >= split.boundary).all()
    assert split.boundary == first_test


def test_split_sorts_by_time_and_does_not_shuffle() -> None:
    ordered = labelled(10)
    scrambled = ordered.iloc[[7, 2, 9, 0, 5, 3, 8, 1, 6, 4]]
    split = chronological_split(scrambled)
    assert split.train["failed_count"].tolist() == list(range(7))
    assert split.test["failed_count"].tolist() == [7, 8, 9]
    assert split.train.index.tolist() == list(range(7))


def test_split_keeps_windows_that_share_the_boundary_time_together() -> None:
    # 4 IPs per time slot, 5 slots = 20 windows. 70 % of 20 = 14 falls inside slot 3.
    rows = [(f"10.0.0.{ip}", T0 + minutes(5 * slot)) for slot in range(5) for ip in range(4)]
    frame = make_windows(rows)
    frame["label"] = 0
    split = chronological_split(frame)
    assert split.boundary == T0 + minutes(15)
    assert len(split.train) == 12  # slots 0-2 only: slightly below 70 %
    assert len(split.test) == 8
    assert (split.test["window_start"] == split.boundary).sum() == 4
    assert split.test["source_ip"].tolist()[:4] == [f"10.0.0.{i}" for i in range(4)]


def test_split_fraction_is_not_hurt_by_float_noise() -> None:
    split = chronological_split(labelled(100), train_fraction=0.29)
    assert len(split.train) == 29


def test_split_records_periods_with_the_window_width_and_class_counts() -> None:
    split = chronological_split(labelled(10, {1, 8, 9}), window="5min")
    assert split.train_period == TimePeriod(start=T0, end=T0 + minutes(35))
    assert split.test_period == TimePeriod(start=T0 + minutes(35), end=T0 + minutes(50))
    assert split.train_balance == ClassBalance(normal=6, attack=1)
    assert split.test_balance == ClassBalance(normal=1, attack=2)
    assert split.window == minutes(5)
    assert split.train_fraction == 0.7


def test_split_metadata_is_plain_json() -> None:
    split = chronological_split(labelled(10, {1, 8}))
    meta = split.to_metadata()
    assert json.loads(json.dumps(meta)) == meta
    assert meta["boundary"] == "2026-11-01T12:35:00+00:00"
    assert meta["train_period"] == {
        "start": "2026-11-01T12:00:00+00:00",
        "end": "2026-11-01T12:35:00+00:00",
    }
    assert meta["test_period"]["start"] == meta["boundary"]
    assert meta["window_seconds"] == 300
    assert meta["train_windows"] == 7
    assert meta["test_windows"] == 3
    assert meta["train_class_counts"] == {"normal": 6, "attack": 1}
    assert meta["test_class_counts"] == {"normal": 2, "attack": 1}
    assert meta["train_fraction"] == 0.7


@pytest.mark.parametrize("bad", [0.0, 1.0, -0.1, 1.5, float("nan"), float("inf"), True])
def test_split_rejects_a_fraction_outside_zero_and_one(bad: float) -> None:
    with pytest.raises(ValueError, match="train_fraction must be strictly between 0 and 1"):
        chronological_split(labelled(10), train_fraction=bad)


def test_split_rejects_a_text_fraction() -> None:
    with pytest.raises(ValueError, match="train_fraction"):
        chronological_split(labelled(10), train_fraction="0.7")  # type: ignore[arg-type]


def test_split_rejects_windows_that_are_not_labelled() -> None:
    with pytest.raises(ValueError, match="no 'label' column"):
        chronological_split(make_windows([("10.0.0.1", T0)]))


def test_split_requires_window_start() -> None:
    frame = pd.DataFrame({"label": [0, 1]})
    with pytest.raises(ValueError, match=r"missing required column\(s\): window_start"):
        chronological_split(frame)


def test_split_rejects_a_bad_window_size() -> None:
    with pytest.raises(ValueError, match="window size"):
        chronological_split(labelled(5), window="0min")


def test_split_of_no_windows_warns_and_returns_empty_sets(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING):
        split = chronological_split(labelled(0))
    assert split.train.empty
    assert split.test.empty
    assert split.boundary is None
    assert split.train_period is None
    assert split.test_period is None
    assert "No windows to split" in caplog.text
    assert split.to_metadata()["boundary"] is None
    assert split.to_metadata()["train_period"] is None
    assert split.to_metadata()["test_period"] is None


def test_split_of_a_single_window_has_nothing_to_train_on(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING):
        split = chronological_split(labelled(1, {0}))
    assert split.train.empty
    assert len(split.test) == 1
    assert "no window: there is nothing to train on" in caplog.text


def test_split_warns_when_the_training_period_has_one_class(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING):
        split = chronological_split(labelled(10, {8, 9}))
    assert not split.train_balance.has_both_classes
    assert "training period has a single class (7 normal, 0 attack" in caplog.text
    assert "test period has no attack window" not in caplog.text


def test_split_warns_when_the_test_period_has_no_attack(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        split = chronological_split(labelled(10, {1, 2}))
    assert split.test_balance.attack == 0
    assert "test period has no attack window (3 normal)" in caplog.text
    assert "single class" not in caplog.text


def test_split_is_silent_when_both_periods_have_both_classes(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING):
        chronological_split(labelled(10, {1, 8}))
    assert caplog.text == ""


def test_split_skips_windows_without_a_start_time_and_works_without_source_ip(
    caplog: pytest.LogCaptureFixture,
) -> None:
    frame = pd.DataFrame(
        {"window_start": [T0 + minutes(5), pd.NaT, T0, T0 + minutes(10)], "label": [0, 1, 0, 1]}
    )
    with caplog.at_level(logging.WARNING):
        split = chronological_split(frame, train_fraction=0.5)
    assert "Skipping 1 window(s)" in caplog.text
    assert len(split.train) + len(split.test) == 3
    assert split.train["window_start"].is_monotonic_increasing


def test_split_does_not_modify_its_input() -> None:
    frame = labelled(10).iloc[::-1]
    before = frame.copy()
    chronological_split(frame)
    assert frame.equals(before)


def test_split_result_is_immutable() -> None:
    split = chronological_split(labelled(10))
    assert isinstance(split, ChronologicalSplit)
    with pytest.raises(AttributeError):
        split.boundary = None  # type: ignore[misc]


# --- build_training_set --------------------------------------------------------------------
def test_build_training_set_labels_then_splits_without_leakage() -> None:
    # One quiet IP all day; the attacker is active at 12:35-12:44 (test period only).
    rows = [("10.0.0.1", T0 + minutes(5 * i)) for i in range(10)]
    rows += [(BRUTE_IP, T0 + minutes(5 * i)) for i in range(3)]  # attacker early: normal
    rows += [(BRUTE_IP, T0 + minutes(35)), (BRUTE_IP, T0 + minutes(40))]
    labels = make_labels([(BRUTE_IP, "2026-11-01T12:36:00Z", "2026-11-01T12:44:00Z")])
    split = build_training_set(make_windows(rows), labels)
    assert split.train_balance.attack == 0
    assert split.test_balance.attack == 2
    assert split.train["window_start"].max() < split.boundary
    assert split.test["window_start"].min() == split.boundary


def test_build_training_set_passes_fraction_and_window_through() -> None:
    windows = make_windows([("10.0.0.1", T0 + minutes(10 * i)) for i in range(10)])
    labels = make_labels([("10.0.0.1", "2026-11-01T12:00Z", "2026-11-01T12:01Z")])
    split = build_training_set(windows, labels, train_fraction=0.5, window="10min")
    assert len(split.train) == 5
    assert split.window == minutes(10)
    assert split.train_period == TimePeriod(start=T0, end=T0 + minutes(50))
