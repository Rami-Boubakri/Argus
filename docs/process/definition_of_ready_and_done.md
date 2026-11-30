# Definition of Ready and Definition of Done

This document defines when an Argus Jira ticket is ready to be worked on
(Definition of Ready) and when it is finished (Definition of Done).
It applies to every ticket in the ARG project and to both team members.

Agreed by: Rami Boubakri, Rayen Haouas
Jira: ARG-39

---

## 1. Definition of Ready (DoR)

A ticket can be moved into a sprint and started only when **all** of the
following are true:

- [ ] **Clear goal**: the ticket states what will be built or changed and why.
- [ ] **Acceptance criteria**: the ticket lists testable acceptance criteria.
- [ ] **Spec references**: the related requirements (FR, NFR, AT) are linked
      in the description.
- [ ] **Estimated**: story points are set.
- [ ] **Dependencies**: every ticket it depends on is Done, or the interface
      it relies on has been agreed by both members.
- [ ] **Owner**: the ticket has an assignee and belongs to the active sprint.
- [ ] **Size**: the work fits in one sprint and one pull request. If not, it
      is split before it starts.

---

## 2. Definition of Done (DoD)

A ticket is Done only when **all** of the following are true.

### 2.1 Code quality

- [ ] `uv run ruff check .` passes with no errors.
- [ ] `uv run ruff format --check .` passes.
- [ ] `uv run mypy` passes in strict mode.
- [ ] No secrets, credentials, real log data or `.mmdb` files are committed.
- [ ] `uv.lock` is in sync with `pyproject.toml` (`uv lock --check`).

### 2.2 Tests

- [ ] New or changed behaviour is covered by unit tests.
- [ ] `uv run pytest` passes on the full suite.
- [ ] Total coverage stays at or above **70%** (enforced by CI).
- [ ] Each new module reaches at least **90%** coverage.
- [ ] Bad or malformed input is tested and never stops the pipeline.
- [ ] Features that process real logs are validated against lab data
      before the ticket is closed.

### 2.3 Version control

- [ ] Work is done on a branch named `<type>/ARG-<id>-<short-name>`
      (for example `feat/ARG-48-geoip`).
- [ ] Commits follow Conventional Commits and include the ticket key,
      for example `feat(geoip): add GeoIP enrichment (ARG-48)`.
- [ ] One ticket per pull request.

### 2.4 Pull request and review

- [ ] The PR description follows the template: Summary, Refs, Changes,
      Notes, Testing, Jira.
- [ ] CI is green.
- [ ] The **other** team member has reviewed and approved the PR.
- [ ] Changes to the shared ECS schema were agreed by both members first.
- [ ] The PR is merged with a merge commit.

### 2.5 After merge

- [ ] The branch is deleted, both locally and on GitHub.
- [ ] Local `main` is updated and the full test suite still passes.
- [ ] The Jira ticket is moved to **Done**.

---

## 3. Changing this document

Either member can propose a change through a pull request that references
ARG-39 or a new ticket. A change applies once both members approve it.