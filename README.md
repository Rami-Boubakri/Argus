# Argus

[![CI](https://github.com/Rami-Boubakri/Argus/actions/workflows/ci.yml/badge.svg)](https://github.com/Rami-Boubakri/Argus/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11-blue)
![Schema](https://img.shields.io/badge/schema-ECS-005571)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)

**Lightweight Python SIEM and intrusion detection system with MITRE ATT&CK-mapped rules and ML anomaly detection.**

Argus parses Linux authentication and web server logs, normalizes them to the
[Elastic Common Schema (ECS)](https://www.elastic.co/guide/en/ecs/current/index.html),
detects attacks with YAML rules mapped to MITRE ATT&CK, flags anomalies with
Z-score and Isolation Forest, enriches alerts with GeoIP, and produces an HTML incident report.

> 🚧 Work in progress, university project (2026).

## Features
- **Ingestion:** `auth.log` (SSH) and Apache access logs, normalized to ECS, timestamps in UTC
- **Rule-based detection:** YAML rules with MITRE ATT&CK technique IDs and 0–100 risk scores
- **Anomaly detection:** per-IP 5-minute baselines, Z-score and Isolation Forest
- **Enrichment:** GeoIP country and ASN, alert deduplication
- **Reporting:** standalone HTML incident report
- **Validation:** tested against a real attack lab (Hydra brute force, Nikto scan) with ground-truth labels

## Pipeline
```mermaid
flowchart LR
    A[Raw logs] --> B[argus detect]
    B --> C[events.jsonl]
    B --> D[alerts.jsonl]
    C --> E[argus analyze]
    D --> E
    E --> F[alerts.enriched.jsonl]
    F --> G[argus report]
    C --> G
    G --> H[report.html]
```

## Quick start
```bash
git clone https://github.com/Rami-Boubakri/Argus.git
cd Argus
uv sync
uv run argus detect logs/ --rules rules/ --events-output events.jsonl --alerts-output alerts.jsonl
uv run argus analyze --events events.jsonl --alerts alerts.jsonl -o alerts.enriched.jsonl
uv run argus report --events events.jsonl --alerts alerts.enriched.jsonl -o report.html
```

## Development
```bash
uv sync --all-groups   # install with dev tools
uv run pytest          # tests + coverage (min 70%)
```
Workflow: GitHub Flow. Branch from `main` (`feat/`, `fix/`, `rule/`, `docs/`),
use [Conventional Commits](https://www.conventionalcommits.org/), and open a PR that
passes CI and has one review.

## Project structure
```
src/argus/
  models/      ECS Event and Alert schema
  ingestion/   log parsers
  detection/   YAML rule engine
  analytics/   Z-score, Isolation Forest, dedup, GeoIP
  reporting/   HTML report
  cli/         argus command line
rules/         detection rules (auth, web)
lab/           attack lab scripts and ground truth
tests/         unit and integration tests
```

## Authors
- **Rami Boubakri** ([@Rami-Boubakri](https://github.com/Rami-Boubakri)): analytics, anomaly detection, reporting
- **Rayen Haouas** ([@RayenHaouas](https://github.com/RayenHaouas)): ingestion, detection rules
