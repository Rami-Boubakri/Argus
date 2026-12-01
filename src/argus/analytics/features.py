"""Turn raw ECS events into per-IP, per-time-window features for anomaly detection.

Why windows?
    One event alone says very little ("one failed login"). Anomaly detectors
    work on behaviour over time ("47 failed logins from one IP in 5 minutes").
    So we group events into one row per (source IP, 5-minute window) and count
    things in each row. Z-score and Isolation Forest then compare those rows.

Output: two pandas DataFrames, one per data source, as agreed in the plan:
    auth: failed_count, success_count, distinct_users, failure_ratio
    web:  request_count, distinct_urls, ratio_4xx, count_404,
          distinct_user_agents, mean_url_length, sensitive_path_hits
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

import pandas as pd

logger = logging.getLogger(__name__)

# Agreed window size (argus.toml can override this later)
DEFAULT_WINDOW = "5min"

# Columns every feature table starts with: who + when
KEY_COLUMNS = ["source_ip", "window_start"]

AUTH_FEATURES = ["failed_count", "success_count", "distinct_users", "failure_ratio"]
WEB_FEATURES = [
    "request_count",
    "distinct_urls",
    "ratio_4xx",
    "count_404",
    "distinct_user_agents",
    "mean_url_length",
    "sensitive_path_hits",
]

# Paths that normal visitors almost never request but scanners always do.
# Matched as substrings, case-insensitive.
SENSITIVE_PATHS = (
    "/.env",
    "/.git",
    "/admin",
    "/wp-login",
    "/wp-admin",
    "/phpmyadmin",
    "/xmlrpc",
    "/config",
    "/backup",
    "/server-status",
    "/cgi-bin",
    "/etc/passwd",
    "/.htaccess",
)

# Map nested ECS fields to short, flat column names we use in pandas
_ECS_TO_COLUMN = {
    "@timestamp": "timestamp",
    "event.dataset": "dataset",
    "event.outcome": "outcome",
    "source.ip": "source_ip",
    "user.name": "user_name",
    "url.original": "url",
    "http.response.status_code": "status_code",
    "user_agent.original": "user_agent",
}


# ---------------------------------------------------------------------------
# LOADING
# ---------------------------------------------------------------------------
def load_events(path: Path) -> pd.DataFrame:
    """Read events.jsonl into a flat DataFrame with the columns we need.

    Bad lines are skipped with a warning instead of crashing (agreed rule:
    bad input never stops the pipeline).
    """
    records: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            if not line.strip():
                continue  # ignore empty lines
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                logger.warning("Skipping invalid JSON on line %d of %s", line_no, path)
    return events_to_frame(records)


def events_to_frame(records: list[dict[str, Any]]) -> pd.DataFrame:
    """Flatten ECS dicts ('source': {'ip': ...}) into columns ('source_ip')."""
    columns = list(_ECS_TO_COLUMN.values())
    if not records:
        return pd.DataFrame(columns=columns)

    flat = pd.json_normalize(records)  # nested keys become "source.ip" etc.
    df = pd.DataFrame({new: flat.get(old) for old, new in _ECS_TO_COLUMN.items()})
    df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True)  # always UTC
    df = df.dropna(subset=["timestamp", "source_ip"])  # can't window without these
    return df


# ---------------------------------------------------------------------------
# FEATURE BUILDERS
# ---------------------------------------------------------------------------
def _group_keys(window: str) -> list[str | pd.Grouper]:
    """Group by source IP and fixed time window (08:00-08:05, 08:05-08:10, ...)."""
    return ["source_ip", pd.Grouper(key="timestamp", freq=window)]


def _finish(features: pd.DataFrame, names: list[str]) -> pd.DataFrame:
    """Flatten the group index into normal columns and fix the column order."""
    features = features.reset_index().rename(columns={"timestamp": "window_start"})
    return features[KEY_COLUMNS + names]


def auth_features(events: pd.DataFrame, window: str = DEFAULT_WINDOW) -> pd.DataFrame:
    """SSH/auth behaviour per IP per window. Brute force = many failures, many users."""
    auth = events[events["dataset"] == "system.auth"]
    if auth.empty:
        logger.warning("No auth events found; auth features are empty")
        return pd.DataFrame(columns=KEY_COLUMNS + AUTH_FEATURES)

    auth = auth.assign(
        failed=(auth["outcome"] == "failure").astype(int),
        success=(auth["outcome"] == "success").astype(int),
    )
    out = auth.groupby(_group_keys(window)).agg(
        failed_count=("failed", "sum"),
        success_count=("success", "sum"),
        distinct_users=("user_name", "nunique"),
    )
    total = out["failed_count"] + out["success_count"]
    # Avoid dividing by zero when a window only has "unknown" outcomes
    out["failure_ratio"] = (out["failed_count"] / total.where(total > 0)).fillna(0.0)
    return _finish(out, AUTH_FEATURES)


def web_features(events: pd.DataFrame, window: str = DEFAULT_WINDOW) -> pd.DataFrame:
    """HTTP behaviour per IP per window. Scanners = many requests, URLs and 404s."""
    web = events[events["dataset"] == "apache.access"]
    if web.empty:
        logger.warning("No web events found; web features are empty")
        return pd.DataFrame(columns=KEY_COLUMNS + WEB_FEATURES)

    url = web["url"].fillna("").astype(str)
    status = pd.to_numeric(web["status_code"], errors="coerce")
    pattern = "|".join(p.replace(".", r"\.") for p in SENSITIVE_PATHS)  # escape dots
    web = web.assign(
        is_4xx=status.between(400, 499).astype(int),
        is_404=(status == 404).astype(int),
        url_length=url.str.len(),
        sensitive=url.str.lower().str.contains(pattern, regex=True).astype(int),
    )
    out = web.groupby(_group_keys(window)).agg(
        request_count=("url", "size"),
        distinct_urls=("url", "nunique"),
        ratio_4xx=("is_4xx", "mean"),
        count_404=("is_404", "sum"),
        distinct_user_agents=("user_agent", "nunique"),
        mean_url_length=("url_length", "mean"),
        sensitive_path_hits=("sensitive", "sum"),
    )
    return _finish(out, WEB_FEATURES)
