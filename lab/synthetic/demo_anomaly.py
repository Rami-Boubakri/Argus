"""See Isolation Forest (and Z-score) work on the synthetic data, with your own eyes.

What this script does, step by step:
    1. Load events.jsonl and turn it into 5-minute windows per IP (features.py).
    2. Use labels.csv (the ground truth) to split windows into:
         normal  = windows that do NOT overlap an attack -> used for TRAINING
         all     = every window                          -> used for DETECTION
       The detectors never see the labels; we only use them afterwards to grade.
    3. Train Isolation Forest + Z-score on normal windows, run both on all windows.
    4. Print what got flagged, with a 'TRUE ATTACK?' column, and a summary table.
    5. Save 3 PNG charts so you can SEE the attacks stand out from normal traffic.

Usage (from the repo root):
    uv run python lab/synthetic/demo_anomaly.py
    # default contamination is 0.005; compare with the old 1%:
    uv run python lab/synthetic/demo_anomaly.py --contamination 0.01 --out data/synthetic/demo
"""

from __future__ import annotations

import argparse
import logging
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # draw straight to PNG files, no window needed (works on any OS / CI)
import matplotlib.pyplot as plt  # noqa: E402  (must come after matplotlib.use)
import pandas as pd  # noqa: E402

from argus.analytics import iforest, zscore  # noqa: E402
from argus.analytics.features import (  # noqa: E402
    AUTH_FEATURES,
    KEY_COLUMNS,
    WEB_FEATURES,
    auth_features,
    load_events,
    web_features,
)
from argus.analytics.zscore import MIN_RATIO_VOLUME  # noqa: E402

WINDOW = pd.Timedelta("5min")  # same window size as features.py

# A few features per source to show as "evidence" in the terminal tables
KEY_FEATURES = {
    "auth": ["failed_count", "success_count", "distinct_users"],
    "web": ["request_count", "count_404", "sensitive_path_hits"],
}

# Columns that add up to "how many events are in this window", per source
EVENT_COUNT = {
    "auth": ["failed_count", "success_count"],
    "web": ["request_count"],
}


# ---------------------------------------------------------------------------
# GROUND TRUTH: which windows are real attacks?
# ---------------------------------------------------------------------------
def load_labels(path: Path) -> pd.DataFrame:
    """Read labels.csv: one row per attack with source_ip, start_utc, end_utc."""
    labels = pd.read_csv(path, encoding="utf-8")
    labels["start_utc"] = pd.to_datetime(labels["start_utc"], utc=True)
    labels["end_utc"] = pd.to_datetime(labels["end_utc"], utc=True)
    return labels


def is_attack(windows: pd.DataFrame, labels: pd.DataFrame) -> pd.Series:
    """True for each window that comes from an attacker IP AND overlaps its attack time.

    Two time ranges overlap when each one starts before the other one ends.
    """
    hit = pd.Series(False, index=windows.index)
    starts = pd.to_datetime(windows["window_start"], utc=True)
    for ip, start, end in zip(
        labels["source_ip"], labels["start_utc"], labels["end_utc"], strict=True
    ):
        same_ip = windows["source_ip"] == ip
        overlaps = (starts < pd.Timestamp(end)) & (starts + WINDOW > pd.Timestamp(start))
        hit |= same_ip & overlaps
    return hit


# ---------------------------------------------------------------------------
# TERMINAL OUTPUT
# ---------------------------------------------------------------------------
def show_hits(
    title: str, hits: pd.DataFrame, labels: pd.DataFrame, score_col: str, features: list[str]
) -> None:
    """Print the flagged windows as a table, with the 'TRUE ATTACK?' column."""
    print(f"\n--- {title}: {len(hits)} window(s) flagged ---")
    if hits.empty:
        return
    table = hits[[*KEY_COLUMNS, score_col, "risk_score", "top_feature", *features]].copy()
    table["window_start"] = table["window_start"].dt.strftime("%H:%M")
    table[score_col] = table[score_col].round(3)
    table["TRUE ATTACK?"] = is_attack(hits, labels).map({True: "YES", False: "no"})
    print(table.to_string(index=False))


def summarize(hits: pd.DataFrame, labels: pd.DataFrame, attackers: set[str]) -> dict[str, object]:
    """Count true alerts, false positives and how many attacker IPs were caught."""
    truth = is_attack(hits, labels)
    caught = set(hits.loc[truth, "source_ip"])
    return {
        "flagged": len(hits),
        "true attack windows": int(truth.sum()),
        "false positives": int((~truth).sum()),
        "attackers caught": f"{len(caught)}/{len(attackers)}",
    }


# ---------------------------------------------------------------------------
# CHARTS
# ---------------------------------------------------------------------------
def plot_histogram(
    scored: dict[str, pd.DataFrame], models: dict[str, iforest.IForestModel], out: Path
) -> Path:
    """Chart 1: how many windows got each anomaly score. Attacks should sit far right.

    Attack windows are only a few, so each one is drawn as a vertical red line:
    solid = above the threshold (detected), dotted = below it (missed tail window).
    Two attack windows with the SAME score draw one line on top of the other,
    so the legend gives the real count.
    """
    fig, axes = plt.subplots(1, len(scored), figsize=(12, 4.5))
    for ax, (name, df) in zip(axes, scored.items(), strict=True):
        cut = models[name].threshold
        normal, attack = df[~df["attack"]], df[df["attack"]]
        ax.hist(
            normal["anomaly_score"],
            bins=40,
            color="tab:blue",
            alpha=0.7,
            label=f"normal ({len(normal)})",
        )
        caught = attack[attack["anomaly_score"] >= cut]
        missed = attack[attack["anomaly_score"] < cut]
        for i, score in enumerate(caught["anomaly_score"]):
            ax.axvline(
                score,
                color="red",
                linewidth=2,
                label=f"attack, detected ({len(caught)})" if i == 0 else None,
            )
        for i, score in enumerate(missed["anomaly_score"]):
            ax.axvline(
                score,
                color="red",
                linewidth=2,
                linestyle=":",
                label=f"attack, below threshold ({len(missed)})" if i == 0 else None,
            )
        ax.axvline(cut, color="black", linestyle="--", label=f"threshold {cut:.3f}")
        ax.set_title(f"{name}: Isolation Forest anomaly score")
        ax.set_xlabel("anomaly score (higher = more anomalous)")
        ax.set_ylabel("number of windows")
        ax.legend(loc="upper center")
    fig.tight_layout()
    path = out / "1_score_histogram.png"
    fig.savefig(path, dpi=120)
    plt.close(fig)
    return path


def plot_auth_scatter(auth: pd.DataFrame, out: Path) -> Path:
    """Chart 2: each dot = one auth window. Color = anomaly score. Attacks get a red X."""
    fig, ax = plt.subplots(figsize=(7, 5))
    dots = ax.scatter(
        auth["failed_count"],
        auth["distinct_users"],
        c=auth["anomaly_score"],
        cmap="viridis",
        s=40,
        edgecolors="none",
    )
    # Red X = attack window (labels.csv). The X at failed_count = 1 is the 1-event
    # tail window: the attack's last attempt, just past a 5-minute boundary.
    attack = auth[auth["attack"]]
    ax.scatter(
        attack["failed_count"],
        attack["distinct_users"],
        marker="x",
        color="red",
        s=150,
        linewidths=2.5,
        label=f"attack window, labels.csv ({len(attack)})",
    )
    # Say in words what each red X is (the two brute-force windows almost overlap)
    big = attack[attack["failed_count"] >= MIN_RATIO_VOLUME]
    tail = attack[attack["failed_count"] < MIN_RATIO_VOLUME]
    if not big.empty:
        counts = ", ".join(str(int(n)) for n in big["failed_count"])
        ax.annotate(
            f"{len(big)} attack window(s): {counts} failures",
            (big["failed_count"].min(), big["distinct_users"].max()),
            xytext=(-170, -25),
            textcoords="offset points",
            fontsize=8,
            color="red",
        )
    for _, row in tail.iterrows():
        ax.annotate(
            "1-event tail window (last attempt)",
            (row["failed_count"], row["distinct_users"]),
            xytext=(10, 10),
            textcoords="offset points",
            fontsize=8,
            color="red",
        )
    ax.set_xscale("symlog")  # 0-2 failures next to 200 failures: log scale keeps both visible
    ax.set_xlabel("failed_count per 5 min (symlog scale)")
    ax.set_ylabel("distinct_users per 5 min")
    ax.set_title("auth windows coloured by Isolation Forest score")
    fig.colorbar(dots, label="anomaly score")
    ax.legend(loc="upper left")
    fig.tight_layout()
    path = out / "2_auth_scatter.png"
    fig.savefig(path, dpi=120)
    plt.close(fig)
    return path


def plot_timeline(
    scored: dict[str, pd.DataFrame], models: dict[str, iforest.IForestModel], out: Path
) -> Path:
    """Chart 3: anomaly score over time. Dots above the dashed line = alerts.

    Colours tell you what the DETECTOR did versus the TRUTH (labels.csv):
        blue dot          normal window, not flagged          (correct)
        orange dot        normal window, flagged              (false positive)
        red dot           attack window, flagged              (detected)
        red hollow circle attack window, NOT flagged          (missed), with its event count
    """
    fig, axes = plt.subplots(len(scored), 1, figsize=(12, 7), sharex=True)
    for ax, (name, df) in zip(axes, scored.items(), strict=True):
        cut = models[name].threshold
        flagged = df["anomaly_score"] >= cut
        groups = [
            (
                ~df["attack"] & ~flagged,
                {"s": 10, "color": "tab:blue", "alpha": 0.6},
                "normal window",
            ),
            (
                ~df["attack"] & flagged,
                {"s": 25, "color": "orange"},
                "normal window flagged (false positive)",
            ),
            (df["attack"] & flagged, {"s": 60, "color": "red"}, "attack window, detected"),
            (
                df["attack"] & ~flagged,
                {"s": 90, "facecolors": "none", "edgecolors": "red", "linewidths": 2},
                "attack window, below threshold",
            ),
        ]
        for mask, style, label in groups:
            part = df[mask]
            ax.scatter(
                part["window_start"], part["anomaly_score"], label=f"{label} ({len(part)})", **style
            )
        # Say WHY a missed attack window is low: it only holds a handful of events
        volume = EVENT_COUNT[name]
        for _, row in df[df["attack"] & ~flagged].iterrows():
            n = int(sum(row[c] for c in volume))
            ax.annotate(
                f"{n} event(s) only",
                (row["window_start"], row["anomaly_score"]),
                xytext=(8, -4),
                textcoords="offset points",
                fontsize=8,
                color="red",
            )
        ax.axhline(cut, color="black", linestyle="--", label=f"threshold {cut:.3f}")
        ax.set_title(f"{name}: anomaly score over time (UTC)")
        ax.set_ylabel("anomaly score")
        ax.legend(loc="upper left", fontsize=8)
    axes[-1].set_xlabel("window start (UTC)")
    fig.tight_layout()
    path = out / "3_score_timeline.png"
    fig.savefig(path, dpi=120)
    plt.close(fig)
    return path


# ---------------------------------------------------------------------------
# MAIN
# ---------------------------------------------------------------------------
def main() -> None:
    parser = argparse.ArgumentParser(description="Visual demo of Argus anomaly detection")
    parser.add_argument("--events", type=Path, default=Path("data/synthetic/events.jsonl"))
    parser.add_argument("--labels", type=Path, default=Path("data/synthetic/labels.csv"))
    parser.add_argument("--out", type=Path, default=Path("data/synthetic/demo"))
    parser.add_argument("--contamination", type=float, default=iforest.DEFAULT_CONTAMINATION)
    args = parser.parse_args()

    logging.basicConfig(level=logging.ERROR)  # hide "constant feature" warnings in the demo
    pd.set_option("display.width", 200)  # wide tables on one line
    args.out.mkdir(parents=True, exist_ok=True)

    # 1. Events -> 5-minute windows per IP
    events = load_events(args.events)
    labels = load_labels(args.labels)
    sources = {
        "auth": (auth_features(events), AUTH_FEATURES),
        "web": (web_features(events), WEB_FEATURES),
    }
    print(
        f"Loaded {len(events)} events, {len(labels)} labelled attacks: "
        f"{sorted(labels['source_ip'])}"
    )

    summary: dict[str, dict[str, object]] = {}
    scored: dict[str, pd.DataFrame] = {}
    models: dict[str, iforest.IForestModel] = {}
    for name, (windows, features) in sources.items():
        # 2. Split: train on windows that do not overlap any attack
        attack_mask = is_attack(windows, labels)
        normal = windows[~attack_mask]
        attackers = set(windows.loc[attack_mask, "source_ip"])  # attackers seen in this source
        print(
            f"\n===== {name.upper()}: {len(windows)} windows "
            f"({len(normal)} normal for training, {int(attack_mask.sum())} attack) ====="
        )

        # 3. Train both detectors on normal only, detect on everything
        model = iforest.fit_model(normal, features, contamination=args.contamination)
        baseline = zscore.fit_baseline(normal, features)
        if model is None or baseline is None:
            print("Not enough normal windows to train, skipping this source")
            continue
        models[name] = model
        if_hits = iforest.detect(windows, model)
        z_hits = zscore.detect(windows, baseline)

        # 4. Show what each detector flagged
        show_hits(
            f"{name} / Isolation Forest (threshold {model.threshold:.3f})",
            if_hits,
            labels,
            "anomaly_score",
            KEY_FEATURES[name],
        )
        show_hits(
            f"{name} / Z-score (z >= {zscore.DEFAULT_THRESHOLD})",
            z_hits,
            labels,
            "z_max",
            KEY_FEATURES[name],
        )
        summary[f"{name} IForest"] = summarize(if_hits, labels, attackers)
        summary[f"{name} Z-score"] = summarize(z_hits, labels, attackers)

        # Keep every window's score (not just the flagged ones) for the charts
        all_scores = iforest.score_windows(windows, model)
        all_scores["attack"] = attack_mask
        scored[name] = all_scores

        # Separation: do attack windows score clearly higher than normal ones?
        dist = all_scores.groupby("attack")["anomaly_score"].agg(["count", "min", "median", "max"])
        dist.index = pd.Index(["attack" if a else "normal" for a in dist.index], name="windows")
        print(f"\nAnomaly score distribution ({name}), threshold = {model.threshold:.3f}:")
        print(dist.round(3).to_string())

    # 5. Side-by-side summary
    print("\n===== SUMMARY (graded with labels.csv, never used for training) =====")
    print(pd.DataFrame(summary).to_string())
    print(
        "Note: each attack's LAST event lands a fraction of a second after a 5-minute "
        "boundary,\n      so it opens one extra 'tail' window with only 1 event. That window "
        "overlaps\n      the label, so it counts as an attack window, but 1 event looks normal "
        "and no\n      detector should flag it."
    )

    # 6. Charts
    if scored:
        paths = [plot_histogram(scored, models, args.out), plot_timeline(scored, models, args.out)]
        if "auth" in scored:
            paths.insert(1, plot_auth_scatter(scored["auth"], args.out))
        print("\nCharts saved:")
        for path in paths:
            print(f"  {path}")


if __name__ == "__main__":
    main()
