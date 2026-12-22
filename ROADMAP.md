# Midnight Monkey roadmap and restart checkpoint

Checkpoint date: **2026-12-22**. Work resumes **January 2027**.

## State at this checkpoint

| Area | State |
|---|---|
| Phase 1 (MVP) | Complete. Collectors, extraction, scoring, STIX/CSV feeds, API keys, public site at https://mm.toormai.com |
| Automation | Cloud Run jobs run 6-hourly and are deployed **manually** (`mm-collector`, `mm-enrich-otx`, `mm-export-public`, `mm-migrate`, `mm-seed`). The GitHub repo has no GCP secrets, so `deploy.yml` is `workflow_dispatch` only |
| Health | `site-check.yml` (daily, GitHub Actions) plus a daily Claude cloud scheduled task ("Midnight Monkey — Daily Health Check", 9am IST) that DMs on failure only. Manage it from the Claude Code routines page. |
| Framework discovery | **Slice 1 shipped** (below). Slices 2 and 3 are planned |
| Data at last export | 1,076 indicators, 12 tracked frameworks, 7 with indicators |

## Framework discovery

Goal: always have good coverage of offensive AI frameworks in the wild without manual seeding.

### Slice 1 (done)

- `midnight_monkey/discovery/repo_links.py`: deterministic GitHub link extraction (defang-aware, reserved paths, AI + offense context gate). Never fetches anything.
- `midnight_monkey/discovery/service.py`: candidate upsert and merge (LLM mention + repo link become one row), review actions, backfill scan, coverage.
- Pipeline step 0 runs link discovery on **every** document, including ones with no indicators (LLM mentions previously only ran on documents that had indicators).
- Migration `005` adds `repo_url`, `best_source_tier`, `discovered_via`, `reviewed_at`, `review_note` to `candidate_frameworks`.
- CLI: `mm candidates list|approve|reject|scan|queue-gold` and `mm coverage`.
- `config/gold_frameworks.yaml`: 10 offensive AI harnesses with in-the-wild reporting, used to **measure** recall. It is a benchmark, not ground truth.
- Baseline: **1/10 tracked** (PentAGI). Other 9 queued by `mm candidates queue-gold`.
- Approval is always manual and creates an `active` framework, which is collected and published.

### Resume checklist (first session back)

1. Deploy: build the image, run the `mm-migrate` job (applies `005`), then redeploy the collector job. All manual.
2. `mm candidates scan` to backfill repo links from stored documents (no LLM, no network).
3. `mm candidates queue-gold`, then `mm candidates list`.
4. Review and approve. Decide scope for the three dual-use runtimes first (Hermes Agent, OpenClaw, oh-my-claudecode). Family choice is currently only `agentic_offense` or `ai_system_attack`.
5. `mm coverage` to see recall move from 10%.
6. Measure gate precision on the real queue (what share of `report_link` candidates are real frameworks) before building slice 2.

### Known limitations of slice 1

- The context gate is a keyword heuristic. A harmless link near an AI/offense sentence still passes (seen in a smoke test). The LLM qualify step in slice 2 is the fix.
- CyberStrikeAI was withdrawn from GitHub on 2026-11-26. Approving it will not yield a live repo; use `associated_repos` for archived copies.
- `upsert_candidate` loads all candidates per call. Fine for hundreds, revisit if the table grows.

### Slice 2 (planned)

- Scheduled GitHub search (topics and queries such as `ai-pentest`, `ai-red-team`, agent + penetration-testing), ranked by recency and star velocity.
- Qualify step: rules plus an LLM classifier (`agentic_offense` / `ai_system_attack` / dual-use runtime / irrelevant). READMEs are hostile input.
- Watch tier (collect but do not publish). **Prerequisite:** filter feeds (`api/routes/feeds.py`), `export-public` and the public routes to published indicators of `active` or unattributed frameworks only. Without this, a non-active framework would leak into feeds.
- Add `evidence_level` to frameworks and indicators: runtime found / actor used it / agent performed action / breach tied to it.
- Log LLM refusals in the pipeline as data. Do not reword prompts to get around them.

### Slice 3 (planned)

- Poll the offsecharnesses.ai index and awesome-lists, diff and queue. Check the index URL and terms first.
- Register and package search (PyPI, npm, Docker Hub).
- Weekly discovery digest to Slack.
- Add `coverage` to the daily health check.
- Add vendor sources behind the in-the-wild reports (Gambit, Acronis, CloudSEK, Kaspersky, TrendAI, Talos, Dragos) to `config/sources.yaml` if missing.

## Phase 2 backlog (January)

1. **Cost optimization**: LLM spend per document, Haiku quality gate coverage, Cloud Run job sizing, collector cadence.
2. **Coming Soon items**: detection rules, Sigma/YAML export, SIEM-ready ingestion (Splunk, QRadar, Sentinel, CrowdStrike).
3. **Corroboration engine**: today only AlienVault OTX raises `independent_sources`. A second source document does not (`pipeline.py` hardcodes 1). Likely off-by-one: a single source scores 0.3 while `scoring.yaml` comments say 0.0. Fix this before claiming multi-source scoring publicly.
4. **Indicator quality**: promptfoo accounts for 740 of 1,076 indicators. It is a legitimate eval tool, so check whether its indicators are signal or its own test fixtures.
5. **Second-model cross-check** on TTP extraction for high-value documents. IOC extraction is already deterministic.
6. **Deploy credentials**: Workload Identity Federation, not a key, then re-enable `deploy.yml` triggers.
7. **Hardening**: bind `docker-compose.yml` Postgres (5433) and Adminer (8082) to `127.0.0.1`.

## Reference

- Research assessed on 2026-12-22: Maes, "Unplug the Model" (SANS Offensive Operations). Useful for the framework list and evidence tiers. Its tag statistics are not used: only 50.4% of findings were strictly supported on re-check, and no tag lift is statistically robust.
- Security rules for this repo live in `.claude/CLAUDE.md` and still apply to everything above.
