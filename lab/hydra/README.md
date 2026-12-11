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

## Validation results

- 44 dedicated tests passed.
- Synthetic end-to-end replay passed.
- Dedicated module coverage: 96.96%.
- Full repository: 1711 tests passed.
- Repository coverage: 99.06%.

## Limitations

Real Hydra capture validation is pending.
Synthetic evidence does not establish real detection
performance or prove the origin of a capture.

Capture periods must remain separate from baseline
and Nikto activity.

The existing baseline collector has limitations when
collecting SSH-only sessions without web log updates.

No real manifest or ground-truth label has been
generated yet.
