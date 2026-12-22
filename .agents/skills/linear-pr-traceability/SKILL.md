---
name: linear-pr-traceability
description: Enforce end-to-end Linear ticket/subticket traceability and the unified 6-section PR format across swarm planning, git branches, commits, pull requests, verifier audits, and Linear status transitions for Elysian Realm OS Stack projects.
---

# Linear-to-PR Traceability & PR Format Contract

Keep system design, Linear tickets (`DAB-NNN`), git branches, pull requests, verifier checks, and Linear status transitions connected end-to-end across all Elysian Realm repositories (`elysian-realm`, `Elysia`, `PhiLia093`, `ElyLD`, `ElyMalloc`, and downstream `nixos`).

## 1. Core Rule - No Orphan PRs

1. Every implementation, bugfix, CI, docs, or tooling PR **must** reference both a public GitHub tracking issue (`Refs #NN` / `Closes #NN` on [Project V2 #1](https://github.com/users/tyler274/projects/1)) and its corresponding Linear issue or subticket (`DAB-NNN`).
2. Use `Refs #NN` / `Refs DAB-NNN` for incremental slices and `Closes` **only** when 100% of acceptance criteria are verified.
3. Never leave unfilled placeholders (`#NN`, `DAB-XXX`) in commits or PR descriptions.

## 2. Branch & Commit Naming

- Branch format: `tp/<wave>-<slug>` (or `tp/dab-<nnn>-<slug>`).
- Commit subjects: **Conventional Commits** (`feat(scope): ...`, `fix(scope): ...`, `docs(scope): ...`, `ci(scope): ...`).
- Commit command: **`git commit -s`** (mandatory DCO 1.1 `Signed-off-by: Name <email>` trailer, enforced locally by `.githooks/commit-msg` and in CI by `.github/workflows/dco.yml`). Optional SSH commit signing via Bitwarden SSH agent is documented in `CONTRIBUTING.md`.
- Zero AI attribution (`Co-Authored-By:`, "Generated with...") anywhere.

## 3. Canonical 6-Section PR Format

Every PR body must include these six headings:

1. `## Summary` - What changed and why, with file/scope overview.
2. `## Traceability` - Exact `Refs DAB-NNN` / `Closes DAB-NNN` links.
3. `## Verification` - Exact commands run on the PR `HEAD` and observed results.
4. `## Unverified` - Every bullet **must** start with `[hardware-blocked]` (referencing `DAB-638`) or `[followup-required: DAB-NNN]`.
5. `## Impact` - Affected crates/modules/workflows/docs and any breaking changes.
6. `## Safety` - `unsafe`/TCB impact, secrets hygiene, licensing/attribution, and rollback notes.

## 4. Verifier & Linear Transitions

- Claimed track → `In Progress`.
- PR opened with URL attached → `In Review`.
- Verifier PASS + CI green + squash-merge → evidence comment + `Done`.

## 5. Author Readiness & Evidence Discipline

- Leave `## Author readiness` checkboxes unchecked for human review where templated.
- Report only checks actually executed on the exact PR `HEAD`, with concrete counts and observed results.
- Separate live hardware runs, VM/emulated runs, and host-only tests honestly.

## 6. No Orphaned Follow-Ups - Closing Gate

Before marking any Linear ticket `DAB-NNN` as `Done`:

1. Inspect `## Unverified` across **every** merged PR linked to `DAB-NNN`.
2. Every concrete software or hardware gap remaining in `## Unverified` must be owned by an **OPEN** Linear ticket `DAB-MMM != DAB-NNN` (with `DAB-638` allowed for genuine bare-metal hardware blockers).
3. Self-referential `[followup-required: DAB-NNN]` tags on a closing PR are **banned**. Either resolve the gap before closing, or file/link a distinct open `DAB-MMM` ticket and cite `[followup-required: DAB-MMM]`.
4. Never close a ticket while any unowned `[followup-required]` bullet remains across its merged PRs.
