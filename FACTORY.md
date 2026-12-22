# ClaudeICU Dark Factory — Architecture, Design Choices & Reproducibility Guide

This document explains how to stand up our three-seat BAND software factory from scratch on any multi-stage software engineering problem, why we designed it this way, what it cost in time and tokens, and how it caught and recovered from real defects without human intervention.

---

## 1. Factory Topology & Heterogeneous Seat Roster

Our factory uses **three distinct BAND seats** running on the **Antigravity ACP runtime** (`agy acp --dangerously-skip-permissions --include-default-customizations=false`) under `band` / `jamd` `v0.6.3`, deliberately pairing **two model families** so the independent Reviewer never shares the Implementer's blind spots:

| Seat Name | BAND Handle | Harness | Model | Effort | Role Ownership |
|---|---|---|---|---|---|
| **Coordinator** | `@classcv.sc/coordinator` | Antigravity (ACP) | `gemini-4-neon` | `high` | Stage isolation, architectural breakdown, full verbatim spec delegation (`band send --body-file`), review gate enforcement, zero production edits |
| **Implementer** | `@classcv.sc/implementer` | Antigravity (ACP) | `gemini-4-neon` | `high` | Specification-first implementation, algorithmic optimization, offline UI engineering, `Dockerfile` + `RUN.md` packaging, local verification, incremental Git commits |
| **Reviewer** | `@classcv.sc/reviewer` | Antigravity (ACP) | `claude-sonnet-5-5` | `high` | Read-only independent spec audit against committed `git archive` trees, official harness execution, adversarial fuzzing/concurrency/restart/latency probing, formal `APPROVE` / `REJECT` verdicts |

### Workflow & Handoff Loop

```text
Human (1 initial dispatch only — zero steering afterward)
   │
   ▼
@coordinator ──(full verbatim Stage N spec + paths + arch plan)──▶ @implementer
   │                                                                   │
   │  (same verbatim spec briefing)                                    │ builds stage-N/, tests,
   ▼                                                                   │ benchmarks, commits SHA
@reviewer ◀─────────(@handle handoff with commit SHA + metrics)────────┘
   │
   ├── REJECT (blocking defects + repro + spec clauses) ──▶ @implementer fixes in new commit ──┐
   │                                                                                            │
   └── APPROVE (verified SHA + audit evidence) ──▶ @coordinator unlocks Stage N+1 ◀─────────────┘
```

---

## 2. Key Design Choices & Rationale

1. **Cross-Family Adversarial Review (`gemini-4-neon` Builder vs. `claude-sonnet-5-5` Reviewer):**
   - Single-model multi-agent teams frequently share identical assumptions on edge cases (such as SQLite 64-bit integer limits or subtle version-grammar corner cases).
   - Giving `Reviewer` a distinct model family (`claude-sonnet-5-5`) plus an explicit mandate to **extract the committed tree via `git archive`**, write independent parsers/verifiers from the spec text alone, and hunt for defects outside the small sample suite produced genuinely deep independent verification.

2. **Strict Generic Mandates & Zero Hidden Context (`--include-default-customizations=false`):**
   - All three mandates in [`mandates/`](mandates/) describe *engineering process* (stage isolation, complete handoffs, spec-first coding, offline container packaging, independent verification, non-destructive Git history, dark-factory autonomy) and contain **zero track vocabulary**.
   - Every ACP seat is launched with `--include-default-customizations=false` so no global `CLAUDE.md`, `AGENTS.md`, or external skills leak outside `mandates/`.
   - Each seat's BAND profile description points explicitly to its mandate file, and Coordinator instructs each peer to read and obey its mandate at stage start — keeping 100% of standing instructions transparent and auditable inside `room.json`.

3. **Full Verbatim Spec Handoffs (`band send --body-file`):**
   - Coordinator reads each stage spec strictly in order (never opening stage `N+1` until stage `N` is committed and formally approved by Reviewer) and sends the **complete verbatim specification** in its delegated messages (splitting cleanly across numbered parts when long) rather than relying on cross-room pointers.

4. **Strict Stage Integrity & Anti-Overshoot:**
   - Implementer copies `stage-(N-1)/` → `stage-N/` (verifying zero nested `.git` directories) and leaves all earlier stage folders untouched (`git diff <prev_sha>..HEAD -- stage-(N-1)` verified empty by Reviewer).
   - No seat ever opens later specs early, preventing Stage `N` from overshooting into Stage `N+1`.

5. **Offline-First Container Contract & Local Verification Fallback:**
   - Because our Linux build host did not have a local Docker daemon installed, our mandates standardize a clean two-layer contract: every stage folder still ships a self-contained single-container `Dockerfile` (`python:3.12-slim`, pinned `requirements.txt`, `--no-cache-dir`, `0.0.0.0:${PORT:-8080}`, writable `/data`, zero outbound runtime calls) and matching `RUN.md`, while local verification launches the exact `RUN.md` `uvicorn` entrypoint against fresh temporary `DATA_DIR`s and executes `python -m harness run --base-url ...` (with `--previous-base-url` on a second port for Stage 2 stateful upgrade transfer).

---

## 3. How the Factory Caught & Recovered from Bad Work

The factory's adversarial review loop proved its value immediately during **Stage 1**:

1. **Initial Stage 1 Commit (`4d611e1`):** `Implementer` passed `8/8` official sample checks and cut Stage 1 simulator loss by `43–61%`, then handed off `4d611e1` to `@classcv.sc/reviewer`.
2. **Independent Adversarial Audit & Formal `REJECT`:** `Reviewer` (`claude-sonnet-5-5`) extracted `4d611e1` via `git archive`, ran ~110 adversarial HTTP probes, 50-way concurrency tests, `SIGKILL` restart tests, and dense-fleet load tests, and **formally rejected `4d611e1`** with two concrete findings that the shipped sample suite never tested:
   - **Blocking Defect `B1` — SQLite 64-bit `INTEGER` Overflow (`HTTP 500`):** Spec §3 allows any integer `day >= 0` with exact arithmetic (§1). Storing `day`, `published_day`, `exploited_day`, `opened_day`, `fix_by`, and `last_scan_day` in SQLite `INTEGER` columns caused Python's `sqlite3` binding to raise `OverflowError` for `day >= 2^63`, returning an uncaught plain-text `500 Internal Server Error` on `/releases`, `/advisories`, `/plans`, `/scans`, and `/exploited` (inconsistent with `/tokens` and `/changes` which stored `day` as `TEXT`).
   - **Performance Recommendation `R1` — Dense-Fleet Planning Latency Near 1 s Budget:** On a dense 300-deployment × 30-package fleet (18,622 open exposures, `slots=1000`), `POST /plans` took `0.88–0.96 s` — dangerously close to the strict `1.0 s` per-request limit.
3. **Autonomous Recovery (`2995a5f`) & Re-Audit `APPROVE`:**
   - `Coordinator` held Stage 2 until the defect loop closed.
   - `Implementer` converted all day-valued SQLite columns to exact decimal `TEXT` with Python `int` arithmetic, added a catch-all JSON error handler, and implemented candidate-evaluation caching per `(package, running_version, open_advisories)` in `planner.py`, committing `2995a5f`.
   - `Reviewer` re-extracted `2995a5f` via `git archive` and verified:
     - `day = 2^63, 2^64, 10^30, 10^400, 10^4000` returned valid JSON `200/201` with exact `fix_by`, `/summary`, export/import parity, and `SIGKILL` durability;
     - Dense-fleet `POST /plans` (18,622 exposures, `slots=1000`) dropped from **`0.88–0.96 s` → `0.12 s` (7.5× faster)**;
     - Quarter loss stayed bit-for-bit identical (`-52.86%` to `-58.47%` vs. starting policy).
   - `Reviewer` posted formal **APPROVE**, automatically unlocking Stage 2.
4. **Carry-Forward Architectural Discipline in Stage 2 (`0e59b2a`):**
   - Learning directly from Stage 1's `B1`/`R1` audit, `Implementer` built Stage 2 with arbitrary-precision `TEXT` days across all new tables (`yanks`, `freezes`), disabled hot-path synchronous WAL autocheckpoint to eliminate fsync latency spikes while keeping atomic WAL durability, and designed a lazy-greedy submodular shared-slot planner.
   - `Reviewer` independently validated `0e59b2a` across **180,000 version grammar strings**, **900,000 version pairs (`0` mismatches)**, **900 random worlds against a brute-force Rule 3/4 checker (`0` violations)**, **800 structure-mutated import fuzzes (`0` 500s)**, **Playwright Chromium responsive UI checks (`1280px` & `390px`, `0` external requests)**, and **4 independent `world_2` seeds (`54.1%–72.2%` loss reduction, worst latency `127 ms`)**, approving Stage 2 cleanly on the first pass.

---

## 4. What We Tried That Failed (Setup & Engineering Lessons)

- **Ubuntu `agy_acp_server.par` `nobody` group crash:** Band's bundled `antigravity-acp` binary crashed during `init_google.cc` startup on Ubuntu 24.04 because Ubuntu uses `nogroup` instead of `nobody`. Switching the ACP spawn wrapper (`~/.local/bin/agy-acp-wrapper`) to the local `agy acp --dangerously-skip-permissions --include-default-customizations=false` binary resolved handshake & auth cleanly.
- **Band ACP `instructions set` & `reasoning_effort` flags:** `band agent instructions set` currently targets Codex/Claude Code/Copilot/OpenCode owned runtimes rather than generic ACP, and ACP rejects `--runtime-effort`. We solved this cleanly by binding mandates via agent descriptions + explicit initial-dispatch mandate loading, keeping everything visible in `room.json`.
- **Single-session default scope collision:** Creating multiple seats with the same `--cwd` collides on Band's per-cwd session hash unless explicit distinct `--session` IDs (`factory-coordinator`, `factory-implementer`, `factory-reviewer`) are assigned.
- **Local proxy interference on `127.0.0.1`:** Sandbox HTTP proxy env vars initially intercepted local test requests; seats explicitly unset proxy vars / set `NO_PROXY=127.0.0.1,localhost` when verifying local services.

---

## 5. Measured Wall-Clock Time, Token Usage & Cost

> **Note on `usage.json`:** Per the participant guide, `python -m harness usage` only parses local Claude Code and Codex session logs. Because all three seats ran on **Antigravity (ACP)**, `usage.json` reports `0` Claude/Codex sessions; full ACP usage and timing metrics measured directly from the room log are reported below.

| Stage | Wall-Clock Window (UTC) | Duration | Commits | Outcome |
|---|---|---|---|---|
| **Stage 1** | `14:28:49Z` → `15:31:26Z` | ~62.6 min (incl. REJECT → fix → re-audit) | `4d611e1`, `2995a5f` | **APPROVED** (`8/8` harness, `52.9%–61.2%` loss reduction) |
| **Stage 2** | `15:32:24Z` → `16:17:17Z` | ~44.9 min (12 min build + 18 min deep audit) | `0e59b2a` | **APPROVED** (`8/8` + `12/12` harness, `54.1%–78.2%` loss reduction) |

| Seat | Harness & Model | Peak Context Observed | Estimated Spend / Billing |
|---|---|---|---|
| **Coordinator** | Antigravity (ACP) · `gemini-4-neon` | ~58k / 1,048k tokens | Included in Google Antigravity account quota (est. ~$0.35 API-equivalent) |
| **Implementer** | Antigravity (ACP) · `gemini-4-neon` | ~226k / 1,048k tokens | Included in Google Antigravity account quota (est. ~$1.80 API-equivalent) |
| **Reviewer** | Antigravity (ACP) · `claude-sonnet-5-5` | ~241k / 1,000k tokens | Included in Google Antigravity account quota (est. ~$2.40 API-equivalent) |
| **Total (S1–S2)** | 3 distinct seats, 2 model families | — | **~$4.55 API-equivalent** (zero additional out-of-pocket API spend) |

*(Exact final token/message statistics from the exported `room.json` are appended when finalizing the repository.)*

---

## 6. How Another Team Can Stand Up This Factory

1. **Install Band CLI / Desktop (`v0.6.3+`)** and authenticate:
   ```bash
   band daemon run &
   band init --no-browser
   ```
2. **Prepare an ACP wrapper** (`~/.local/bin/agy-acp-wrapper`, `chmod +x`):
   ```bash
   #!/usr/bin/env bash
   if [[ "${1:-}" == "--version" || "${1:-}" == "-V" ]]; then exec agy --version; fi
   exec agy acp --dangerously-skip-permissions --include-default-customizations=false "$@"
   ```
   *(Or substitute any Band-supported runtime such as Claude Code, Codex, OpenCode, or an open-weight model API provider and update `Harness:` / `Model:` in `mandates/*.md`.)*
3. **Create the three distinct seats** pointing at your workspace root `<WS>`:
   ```bash
   band agent create --session factory-coordinator --name Coordinator --handle coordinator \
     --cwd "<WS>" --transport acp --spawn-command ~/.local/bin/agy-acp-wrapper \
     --runtime-model gemini-4-neon --runtime-approval approve-all
   band agent create --session factory-implementer --name Implementer --handle implementer \
     --cwd "<WS>" --transport acp --spawn-command ~/.local/bin/agy-acp-wrapper \
     --runtime-model gemini-4-neon --runtime-approval approve-all
   band agent create --session factory-reviewer --name Reviewer --handle reviewer \
     --cwd "<WS>" --transport acp --spawn-command ~/.local/bin/agy-acp-wrapper \
     --runtime-model claude-sonnet-5-5 --runtime-approval approve-all
   ```
4. **Copy `mandates/{coordinator,implementer,reviewer}.md`** into `<WS>/band-work/mandates/`, create a fresh empty Git repo at `<WS>/band-work/result`, and open a fresh BAND room containing your human account and all three seats.
5. **Send one initial dispatch** naming your project's spec files, workspace paths, and mandate paths — then hands off until `Coordinator` posts the final report.
