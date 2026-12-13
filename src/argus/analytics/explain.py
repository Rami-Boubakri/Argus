"""Rank the features that drove an anomaly alert (ARG-72, explainable anomaly alerts).

The three detectors say THAT a window is anomalous; this module says WHY, in the same
form for all of them: the top features of the window, each with its observed value, its
normal (baseline) value and how far it is from normal in units of the normal spread.

    deviation = (value - baseline) / spread        (a z-score)

How each detector feeds it (see their detect() functions):
    * Z-score           the per-feature z-scores against the baseline mean and floored
                        standard deviation, positive side only (like the detector itself)
    * Isolation Forest  the distance from the normal median in units of the normal spread,
                        both sides (the forest also isolates "too low" values)
    * Random Forest     the same standardized distance, weighted by the forest's
                        feature_importances_, against the windows the forest judged normal

Everything here is plain arithmetic on numbers already computed by the detectors: no new
dependency, no randomness, and a fixed tie-break (the feature order), so the same input
always gives the same explanation.
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Mapping, Sequence

import pandas as pd

from argus.models.schema import FeatureContribution

__all__ = [
    "DEFAULT_TOP_N",
    "EXPLANATION_COLUMN",
    "check_top_n",
    "explain_rows",
    "explanation_text",
    "top_contributions",
]

DEFAULT_TOP_N = 3  # features listed per alert (ticket ARG-72)
EXPLANATION_COLUMN = "explanation"  # detect() column holding one tuple per flagged window


def check_top_n(top_n: int) -> int:
    """Return top_n if it is a positive integer, else raise ValueError."""
    if isinstance(top_n, bool) or not isinstance(top_n, int) or top_n < 1:
        raise ValueError(f"top_n must be a positive integer, got {top_n!r}")
    return top_n


def _finite(value: object) -> float | None:
    """value as a finite float, or None for text, NaN, infinity and missing values."""
    if isinstance(value, bool):
        return float(value)
    try:
        number = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def top_contributions(
    values: Mapping[str, object],
    baseline: Mapping[str, float],
    deviations: Mapping[str, object],
    *,
    weights: Mapping[str, float] | None = None,
    top_n: int = DEFAULT_TOP_N,
    two_sided: bool = True,
) -> tuple[FeatureContribution, ...]:
    """The top_n features of one window, strongest first.

    values      observed value per feature
    baseline    normal value per feature
    deviations  signed standardized deviation per feature; its key order is the tie-break
    weights     optional importance per feature (Random Forest); the ranking strength is
                then weight x |deviation| and the weight is stored in the contribution
    two_sided   False keeps only features above normal (Z-score), True ranks by |deviation|

    Features with a missing or non-finite number, or a ranking strength of 0 (exactly
    normal, gated, or a zero weight), are left out, so a window can have fewer than top_n
    contributions. Raises ValueError for a bad top_n.
    """
    check_top_n(top_n)
    ranked: list[tuple[float, int, FeatureContribution]] = []
    for order, (feature, raw_deviation) in enumerate(deviations.items()):
        deviation = _finite(raw_deviation)
        value = _finite(values.get(feature))
        base = _finite(baseline.get(feature))
        if deviation is None or value is None or base is None:
            continue
        strength = abs(deviation) if two_sided else deviation
        weight: float | None = None
        if weights is not None:
            weight = _finite(weights.get(feature))
            if weight is None or weight < 0:
                continue
            strength *= weight
        if strength <= 0:
            continue
        contribution = FeatureContribution(
            feature=feature, value=value, baseline=base, deviation=deviation, weight=weight
        )
        ranked.append((-strength, order, contribution))
    ranked.sort(key=lambda item: (item[0], item[1]))
    return tuple(item[2] for item in ranked[:top_n])


def explain_rows(
    values: pd.DataFrame,
    baseline: Mapping[str, float],
    deviations: pd.DataFrame,
    *,
    weights: Mapping[str, float] | None = None,
    top_n: int = DEFAULT_TOP_N,
    two_sided: bool = True,
) -> list[tuple[FeatureContribution, ...]]:
    """top_contributions() for every row of two aligned tables (same index, same order).

    values holds the observed feature values and deviations the standardized deviations
    (its column order is the tie-break). Returns one tuple per row, in row order, ready to
    be stored as the EXPLANATION_COLUMN of a detect() table.
    """
    check_top_n(top_n)
    if len(values) != len(deviations):
        raise ValueError("values and deviations must have the same number of rows")
    columns: Sequence[str] = [str(c) for c in deviations.columns]
    out: list[tuple[FeatureContribution, ...]] = []
    for value_row, deviation_row in zip(
        values.to_dict("records"), deviations.to_dict("records"), strict=True
    ):
        ordered = {name: deviation_row[name] for name in columns}
        out.append(
            top_contributions(
                {str(k): v for k, v in value_row.items()},
                baseline,
                ordered,
                weights=weights,
                top_n=top_n,
                two_sided=two_sided,
            )
        )
    return out


def explanation_text(contributions: Iterable[FeatureContribution]) -> str:
    """The summaries joined into one line ("a vs baseline b (...); c vs baseline d (...)")."""
    return "; ".join(item.summary for item in contributions)
