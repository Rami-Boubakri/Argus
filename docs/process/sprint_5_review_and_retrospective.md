# Sprint 5 Review and Retrospective

- **Jira:** ARG-57 (Epic: ARG-11 — EP8 – Documentation & Project Management)
- **Spec refs:** NFR-DOC-01
- **Participants:** Rami Boubakri, Rayen Haouas
- **Sprint dates:** 2026-12-07 to 2026-12-09
- **Date:** 2026-12-09
- **Final `main` commit:** `0ba197d`

---

## 1. Sprint 5 Review

### 1.1 Delivery summary

Sprint 5 contained **9 tickets (22 story points)**. **7 tickets (19 story points)** were completed and merged, including ARG-74, which was added during the sprint. ARG-57 is completed by this document. ARG-56 is carried over to Sprint 6.

| Key | Type | Assignee | Points | Summary | PR | Status |
| --- | --- | --- | ---: | --- | --- | --- |
| ARG-50 | Story | Boubakri Rami | 2 | Implement the `argus report` command | #37 | Done |
| ARG-51 | Story | Rayen Hs | 3 | Add static analysis and advisory quality gates to CI | #39 | Done |
| ARG-52 | Story | Boubakri Rami | 5 | Generate a self-contained HTML report from a Jinja2 template | #34 | Done |
| ARG-53 | Story | Boubakri Rami | 3 | Present alert evidence in the report and escape untrusted content | #36 | Done |
| ARG-54 | Story | Boubakri Rami | 2 | Summarise alerts by severity and by detection type | #35 | Done |
| ARG-55 | Story | Boubakri Rami | 3 | Demonstrate the end-to-end pipeline on sample logs | #38 | Done |
| ARG-56 | Story | Rayen Hs | 2 | Publish architecture documentation in the repository | — | Carried over |
| ARG-57 | Task | Boubakri Rami | 1 | Hold the Sprint 5 review and retrospective | This PR | Done with this PR |
| ARG-74 | Story | Boubakri Rami | 1 | Restructure README into a complete project reference | #40 | Done |

**Story points by assignee:** Boubakri Rami 17, Rayen Hs 5.

### 1.2 Quality gates at sprint close, `main` at `0ba197d`

- `uv lock --check` — passed, 91 packages resolved.
- `uv run --locked ruff check .` — all checks passed.
- `uv run --locked ruff format --check .` — 84 files already formatted.
- `uv run --locked mypy --strict` — no issues found in 31 source files.
- `uv run --locked bandit -r src/` — zero findings.
- `uv run --locked pip-audit` — no known vulnerabilities; the private `argus` package is skipped because it is not published on PyPI.
- `uv run --locked pytest` — **1,385 passed** in 183.65 s, **98.76% global coverage**, gate 70%.
- `src/argus/reporting/html_report.py` is at 100% coverage.
- Every gate above now runs in CI on every pull request since ARG-51.

### 1.3 Increment demonstration

The increment demonstrated to the supervising professor is the complete pipeline, from raw logs to the HTML report.

1. **End-to-end pipeline on sample logs, ARG-55:** run `uv run python scripts/demo_pipeline.py --open`. The script generates seeded sample logs, runs `argus detect`, `argus analyze` and `argus report` as separate processes, and re-runs the analysis from the saved files to confirm identical output. All output goes to `scratch/demo-e2e/`, which is git-ignored.
2. **Reference run, Windows laptop, Python 3.11:**

| Stage | Result |
| --- | --- |
| Input | 2,200 valid log lines, 4 malformed lines rejected and journalled |
| `detect` | 8 rules loaded, 2,200 events, 671 rule alerts |
| `analyze` | 8 anomaly alerts, 661 duplicates merged, 18 final alerts |
| `report` | 18 alerts, 679 occurrences: critical 3, high 5, medium 10 |
| Re-run from files | Identical output |
| Total pipeline time | About 9 s |

3. **HTML report, ARG-50, ARG-52, ARG-53, ARG-54:** the self-contained report opens offline in a browser. It shows the summary by severity, detection type and rule, a Top sources table limited to 10 entries, and one evidence card per alert. Untrusted log text is escaped and truncated, and the occurrence count of each alert is 1 + `duplicate_count`.
4. **CI quality gates, ARG-51:** the pull request checks show lint, format, strict typing, Bandit, pip-audit and pytest with the coverage gate. The initial review fixed one Bandit B101 finding in the authentication parser and upgraded `filelock` from 4.2.10 to 4.3.3 to clear 30 advisories.
5. **Project reference, ARG-74:** the restructured README documents the architecture, the CLI, the detection content, configuration, validation and the contribution workflow.

---

## 2. Sprint 5 Retrospective

### 2.1 What went well

- **The reporting epic landed in full:** ARG-52, ARG-54, ARG-53 and ARG-50 were merged in dependency order with no rework, and the end-to-end demo ARG-55 built directly on them.
- **Quality stayed high while the code grew:** the test suite reached 1,385 tests at 98.76% coverage, and the HTML report module is fully covered.
- **Security is now enforced, not just checked by hand:** ARG-51 made Bandit and pip-audit blocking CI gates, and its review fixed a real finding and a vulnerable transitive dependency without adding any suppressions.
- **The demo is repeatable:** a single command reproduces the full pipeline on seeded data and verifies that a re-run from files gives identical output.
- **The README now matches the real project:** the MIT licence, qualified configuration keys and the CI gates are documented in one place.

### 2.2 What did not go well

- **Parallel edits to a shared file caused a merge conflict:** ARG-51 and ARG-74 both changed `README.md`, so PR #40 conflicted with `main` after PR #39 merged and needed a manual merge.
- **Copying from chat corrupted Markdown:** pasting copied text dropped badge images and opening parentheses before inline code, which needed an extra restore commit on the README branch.
- **Workload was unbalanced:** 17 of the 22 story points were assigned to one person, and the one carried-over ticket, ARG-56, is on the other side.
- **The Sprint 4 retrospective was not written down:** `docs/process/` holds the Sprint 3 review but no Sprint 4 document, so the Sprint 4 improvements were not tracked in the repository.
- **A small CLI help bug slipped through:** `argus train --help` prints "Default: model_dir of ." because Rich markup swallows the text in square brackets.

### 2.3 Concrete improvements for Sprint 6

1. **Announce shared-file edits and rebase before review:** when a ticket touches `README.md` or another shared document, say so at the start of the ticket and run `git fetch origin && git merge origin/main` before requesting review.
2. **Never paste whole documents from chat:** whole Markdown files are written with a restore script verified by a SHA-256 hash, or edited directly in VS Code.
3. **Balance Sprint 6 around the lab dependency:** ARG-58, the isolated laboratory, is started first because ARG-59 to ARG-63 depend on it. The optional cut-list items ARG-68 and ARG-69 are only started once every mandatory ticket is done.
4. **Record every retrospective in `docs/process/`:** the Sprint 6 review and close-out, ARG-67, is committed as a document like this one.
5. **Fix the `argus train --help` default text:** open a small fix ticket to escape the square brackets in the Rich help strings.

---

## 3. Sprint Closeout Decision

- **Completed:** ARG-50, ARG-51, ARG-52, ARG-53, ARG-54, ARG-55, ARG-74, and ARG-57 with this PR.
- **Carried over:** ARG-56, publish architecture documentation in the repository, 2 points, moves to ARG Sprint 6 with Rayen Hs as assignee.
- **Action:** close **ARG Sprint 5** in Jira and start **ARG Sprint 6**, 2026-12-10 to 2026-12-12, goal "Lab capture, evaluation, final demo": the 12 planned tickets ARG-58 to ARG-69, 47 story points including the optional ARG-68 and ARG-69, plus ARG-56.
