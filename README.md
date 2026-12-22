# ClaudeICU Dark Factory — Exposure Track

**Team:** `ClaudeICU` (`@claudeicu`)  
**Track:** `exposure` (Starfield Labs × BAND: Dark Factory Hackathon, Dec 2026)  
**Completed & Verified Stages:** `stage-1/`, `stage-2/` *(updated before final push if `stage-3/` completes and passes independent review before cutoff)*

## What This Repository Contains

Every line of production service code inside `stage-1/` and `stage-2/` was planned, implemented, verified, audited, fixed, and committed autonomously by a three-seat BAND software factory in a single dark-factory room (`Exposure Dark Factory`), with **zero human steering** after the initial dispatch.

```text
dark-factory-exposure/
  README.md          Team, track, results summary, and how to read this repository
  FACTORY.md         Reusable 3-seat factory architecture, design choices, costs, and failure recovery
  mandates/          Generic, track-agnostic standing mandates for all 3 BAND seats
    coordinator.md   Coordinator  — Antigravity (ACP) · gemini-4-neon
    implementer.md   Implementer  — Antigravity (ACP) · gemini-4-neon
    reviewer.md      Reviewer     — Antigravity (ACP) · claude-sonnet-5-5
  room.json          Unchanged full-session export downloaded from the BAND console
  usage.json         Output of `python -m harness usage` (ACP runtime usage detailed in FACTORY.md)
  stage-1/           Complete, self-contained Stage 1 service (Dockerfile, RUN.md, source)
  stage-2/           Complete, self-contained Stage 2 service (Dockerfile, RUN.md, source + offline UI)
```

## How to Read the Engineering Trail

1. **Generic Factory Blueprint:** Start with [`FACTORY.md`](FACTORY.md) and [`mandates/`](mandates/). Every mandate is strictly generic (zero track vocabulary) and passes `python -m harness check` Gate 1 & Gate 4.
2. **Autonomous Git History (Unrewritten):**
   - `4d611e1` — Stage 1 initial implementation by `Implementer` (11 files, 2,730 LOC)
   - `2995a5f` — Stage 1 defect-recovery commit triggered by `Reviewer`'s independent **REJECT** (`B1`: arbitrary-precision day storage preventing SQLite int64 overflow; `R1`: candidate caching cutting dense-fleet `/plans` latency from `0.88–0.96 s` to `0.12 s`)
   - `0e59b2a` — Stage 2 cumulative implementation by `Implementer` (12 files, 4,778 LOC: four-ecosystem version grammars, yanks, freezes, freeze-aware shared-slot submodular planner, Stage-1 upgrade import, and zero-dependency offline operations dashboard), approved on first pass by `Reviewer`
3. **Full BAND Collaboration Log:** [`room.json`](room.json) preserves the complete, unaltered BAND session showing verbatim spec handoffs (`@handle` exchanges in both directions across all three seats), tool calls, adversarial test outputs, formal `REJECT` → fix → `APPROVE` loops, and zero human steering after initial dispatch.

## Verification Summary

| Stage | Official Harness | Independent Reviewer Verification | Exposure Quarter Loss Reduction (vs. Starting Policy) | Worst Latency |
|---|---|---|---|---|
| **Stage 1** (`2995a5f`) | `8/8 PASS` (`0` leaks) | ~110 HTTP edge probes, `day = 2^63..10^4000`, SIGKILL restart, 50-way concurrency, export/import round-trip | **52.9% – 61.2%** across 8 seeds (`largest()` seed 5: **58.5%**) | `120 ms` dense fleet (18.6k exposures, 1000 slots) |
| **Stage 2** (`0e59b2a`) | `8/8` (S1) + `12/12` (S2) `PASS` (`0` leaks) | 180k version strings & 900k pair checks (`0` mismatches), 900 random-world Rule 3/4 brute-force proofs (`0` violations), 800 mutated-import fuzzes (`0` 500s), Playwright UI audit (`0` external requests, responsive `1280px` & `390px`) | **54.1% – 78.2%** across 8 seeds (`largest()` seed 5: **78.2%**, seed 9: **72.2%**) | `54–127 ms` simulator; `262–376 ms` dense fleet |

## Running Any Stage

Each stage folder is completely self-contained with its own `Dockerfile`, `requirements.txt`, and `RUN.md`. Example for Stage 2:

```bash
docker build -t exposure-stage-2 ./stage-2
docker run --rm -p 8080:8080 exposure-stage-2
curl http://127.0.0.1:8080/health
# Open http://127.0.0.1:8080/dashboard in a browser
```

Offline submission verification from the kickoff repo:

```bash
python -m harness check /path/to/dark-factory-exposure --track exposure
python -m harness run --track exposure --repo /path/to/dark-factory-exposure --all --mode isolated
```
