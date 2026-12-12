# Hydra evidence validation (ARG-60)

## Specification references

FR-LAB-03, FR-LAB-05, AT-13.

## Purpose

Validate recorded SSH authentication evidence from the
authorized isolated laboratory and prepare ground-truth
labels for detector evaluation.

## Capture structure

    lab/hydra/captures/CAPTURE_ID/
        capture.json
        logs/
            auth.log
            access.log

Raw captures are excluded from Git.

## Validation

The validator checks capture metadata, UTC timestamps,
allowed source addresses, authentication evidence,
scenario separation and SHA-256 log fingerprints.

It reuses the centralized ECS schema, existing parsers,
feature extraction and YAML detection engine.

Detection alerts are reported but are not required for
capture acceptance, avoiding evaluation selection bias.

## Ground truth

Labels use the shared CSV format:

    source_ip,start_utc,end_utc,attack_type,tool

The attack type is brute_force and the tool is hydra.
Duplicate labels are ignored and overlapping labels
for the same source are rejected.

## CLI options

Run:

    uv run python lab/hydra/validate_hydra.py --help

The validator supports manifest export, label export
and verification of recorded log fingerprints.

## Implementation validation

- 44 dedicated tests passed.
- Synthetic end-to-end replay passed.
- Dedicated module coverage: 96.96%.
- Full repository at implementation validation:
  1711 tests passed.
- Repository coverage: 99.06%.

## Real laboratory validation

Capture ID: hydra-20261212T164138Z.

| Parameter | Value |
|---|---|
| Date | 2026-12-12 |
| Tool | Hydra 9.7 |
| Source | 192.168.33.130 |
| Target | 192.168.33.131 |
| Start UTC | 16:41:38 |
| End UTC | 16:41:47 |
| Duration | 9 seconds |
| Raw authentication records | 37 |
| Parsed authentication events | 16 |
| Failed authentications | 15 |
| Successful authentications | 1 |
| Authentication feature windows | 1 |
| Web events | 0 |
| Validation | PASS |
| Integrity verification | OK |

### Rule detection results

| Rule | Alerts |
|---|---:|
| SL-AUTH-001 - SSH Brute Force | 1 |
| SL-AUTH-003 - Success After Failures | 1 |

### CLI replay

The recorded capture was replayed successfully through
the standard ARGUS CLI.

- detect: 8 rules loaded, 16 events and 2 alerts exported.
- analyze: 16 events loaded, 2 rule alerts retained.
- Unsupported authentication records: 21.
- No anomaly alerts were generated because the anomaly
  detectors lacked sufficient training windows or models.

### Evidence deliverables

- lab/hydra/manifest.json
- lab/ground_truth/labels.csv

The manifest records capture statistics, rule alerts,
UTC timestamps and SHA-256 fingerprints.

Raw capture files remain excluded from Git and are
transferred privately for final detector evaluation.

## Limitations

The real capture contains one authentication feature
window and cannot independently establish detector
precision, recall or F1-score.

The CLI replay did not use the normal-only baseline.
Z-score and Isolation Forest were skipped because
insufficient training windows were available.
Random Forest models were not available.

GeoIP enrichment was skipped because the optional
databases were unavailable.

Unsupported PAM, session and connection records are
not normalized by the authentication parser.

Capture periods must remain separate from baseline
and Nikto activity.

The existing baseline collector has limitations when
collecting SSH-only sessions without web log updates.

Combined detector evaluation remains a separate task.
