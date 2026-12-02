# Sprint 3 Review and Retrospective

- **Jira:** ARG-40 (Epic: ARG-11 — EP8 – Documentation & Project Management)
- **Spec refs:** NFR-DOC-01
- **Participants:** Rami Boubakri, Rayen Haouas
- **Date:** 2026-12-02
- **Final `main` commit:** `9d4c72a`

---

## 1. Sprint 3 Review

### 1.1 Delivery summary

All **12 planned tickets (43 story points)** were completed, plus **1 Sprint 4 ticket pulled ahead (ARG-48, 5 story points)** — **48 story points delivered** with **0 carried over**.

| Key | Type | Assignee | Points | Summary | PR |
| --- | --- | --- | ---: | --- | --- |
| ARG-29 | Story | Rayen Hs | 3 | Record rejected log lines and route files to the matching parser | #17 |
| ARG-30 | Story | Rayen Hs | 3 | Define the YAML rule format and a safe rule loader | #19 |
| ARG-31 | Story | Rayen Hs | 8 | Implement the rule evaluation engine | #21 |
| ARG-32 | Story | Rayen Hs | 5 | Author the authentication detection rules (`SL-AUTH-001`..`004`) | #23 |
| ARG-33 | Story | Boubakri Rami | 3 | Implement JSONL export and the alert loader | #16 |
| ARG-34 | Story | Rayen Hs | 5 | Implement the `argus detect` command | #24 |
| ARG-35 | Story | Rayen Hs | 2 | Standardise CLI exit codes, configuration loading and file-only I/O | #25 |
| ARG-36 | Story | Boubakri Rami | 5 | Build anomaly alerts from Z-score and Isolation Forest windows | Done |
| ARG-37 | Story | Boubakri Rami | 5 | Deduplicate repeated alerts within a 15-minute window | Done |
| ARG-38 | Task | Boubakri Rami | 2 | Set up the Jira Scrum project and import the product backlog | Done |
| ARG-39 | Task | Boubakri Rami | 1 | Agree the Definition of Ready and the Definition of Done | #20 |
| ARG-40 | Task | Boubakri Rami | 1 | Hold the Sprint 3 review and retrospective | This PR |
| ARG-48 *(pulled from Sprint 4)* | Story | Boubakri Rami | 5 | Enrich alerts with local GeoIP country and ASN data | #18 |

One maintenance PR (**#22**, `chore: fix ruff formatting and mypy default target`) was also merged to bring all pre-existing files into compliance with the ARG-39 Definition of Done.

### 1.2 Quality gates at sprint close — `main` @ `9d4c72a`

- `uv run ruff check .` — passed.
- `uv run ruff format --check .` — 62 files formatted.
- `uv run mypy` — passed in strict mode (26 source files).
- `uv run pytest` — **627 passed**, **97.94% global coverage** (gate: 70%).
- `uv lock --check` — passed (74 packages).
- Centralized ECS `Event`, `Alert`, and `MitreTechnique` models stayed stable across every PR.

### 1.3 Increment demonstration (what is shown to the supervising professor)

1. **End-to-end rule detection — `argus detect` with authentication rules:**

       uv run argus detect tests/fixtures/logs --rules rules/auth \
         --events-output data/events.jsonl --alerts-output data/alerts.jsonl

   Loads all 4 authentication YAML rules (`SL-AUTH-001`..`004`), normalizes 6 synthetic auth log lines into ECS `Event` JSONL records, and emits 2 standardized `Alert` records (`SL-AUTH-001` SSH brute force and `SL-AUTH-003` success after failures) with MITRE ATT&CK tags and contributing event references.

2. **Real Ubuntu lab validation:**
   Running `argus detect` on 237 real Ubuntu lab log lines (206 syslog, 28 Apache access, 3 SSH auth) produces 237 normalized ECS events, 0 false-positive alerts, and exit code `0`.

3. **Anomaly alert builder, deduplication, and GeoIP enrichment:**
   Demonstrate `alert_builder` converting Z-score and Isolation Forest windows into standardized ECS `Alert` objects, `dedup` collapsing repeated alerts inside a 15-minute window while preserving evidence, `export/jsonl` round-tripping events and alerts atomically, and `geoip` enriching public IPs with country/ASN metadata while marking internal/private IPs safely.

4. **Standardized CLI conventions (ARG-35):**
   Show exit codes (`0` success, `1` runtime/config error, `2` invalid arguments), shared config loading, and `train` / `analyze` / `report` registered as placeholders ready for Sprint 4.

---

## 2. Sprint 3 Retrospective

### 2.1 What went well

- **100% sprint completion plus ahead-of-schedule work:** all 43 planned points landed on `main` plus ARG-48 (5 points) from Sprint 4, with zero carryover.
- **High code and test quality:** test count grew to 627 with 97.94% global coverage, and every new module exceeded the 90% DoD target (most at 97–100%).
- **Clean parallel work without merge friction:** keeping the centralized ECS schema stable let detection/CLI work (Rayen) and analytics/export/GeoIP work (Rami) move in parallel with zero breaking changes.
- **Process maturity:** adopting the formal DoR/DoD (ARG-39), fixing repo-wide formatting and `mypy` defaults (PR #22), agreeing on OI-10 (`SL-AUTH-004` / `password_spraying.yml`), and validating against real Ubuntu lab logs made reviews fast and consistent.

### 2.2 What should change

- **Quality-gate drift before DoD existed:** 16 pre-existing files failed `ruff format --check .` and bare `uv run mypy` had no default target until PR #22 cleaned them up.
- **Manual copy-paste and GitHub UI hiccups:** copy-pasting code/docs occasionally introduced formatting issues (missing newlines or escaped Markdown in Notepad), and a GitHub merge-status spinner once caused an unnecessary empty commit on an already-merged PR.
- **CLI interoperability still untested across commands:** `train`, `analyze`, and `report` are placeholders for now, so cross-command JSONL handoff is only tested for `detect`.

### 2.3 Concrete improvements for Sprint 4

1. **Enforce the full ARG-39 DoD command on every PR before pushing:** run `uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest && uv lock --check` locally and always paste files into VS Code (not Notepad).
2. **Reuse `src/argus/cli/common.py` in `train` and `analyze` (ARG-42, ARG-43):** every new CLI command uses the shared exit codes (`0`/`1`/`2`), config loader, and path validation from day one.
3. **Add an end-to-end integration test across `detect` → `train` → `analyze`:** once ARG-42, ARG-43, and ARG-47 land, verify file-only JSONL handoff between commands in one integration test.
4. **Agree the web-rule half of OI-10 early (ARG-41):** confirm the rule ID and filename for `rules/web/suspicious_requests.yml` before opening the ARG-41 PR, just like we did for `SL-AUTH-004`.

---

## 3. Sprint Closeout Decision

- **Completed:** ARG-29, ARG-30, ARG-31, ARG-32, ARG-33, ARG-34, ARG-35, ARG-36, ARG-37, ARG-38, ARG-39, ARG-40, and ARG-48 (pulled ahead from Sprint 4).
- **Carried over / returned to backlog:** None.
- **Action:** Close **ARG Sprint 3** in Jira and start **ARG Sprint 4** (remaining 8 tickets, 30 story points: ARG-41 through ARG-47, plus ARG-49).