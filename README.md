# Midnight Monkey — AI Adversary Intel Feed

> Open source threat intelligence for agentic offensive frameworks and AI-system attack tooling.

[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![CI](https://github.com/CovertlyOvert/midnight-monkey/actions/workflows/ci.yml/badge.svg)](https://github.com/CovertlyOvert/midnight-monkey/actions)
[![Python](https://img.shields.io/badge/python-3.12%2B-blue.svg)](https://python.org)

---

## What is Midnight Monkey?

Midnight Monkey tracks AI-offensive frameworks — agentic attack tools (Cairn, ARTEX, PentAGI, Strix, HexStrike-AI) and AI-system attack tooling (garak, PyRIT, promptfoo) — and publishes structured threat intelligence about them.

**Key properties:**
- **Hallucination-resistant** — LLM never originates indicator values. Deterministic extraction first, verbatim grounding check on every value. Zero ungrounded values published.
- **SIEM-ready** — STIX 2.1 bundles, CSV/JSON feeds. TAXII 2.1 and webhooks in Phase 2.
- **Confidence-scored** — 0–100 score based on source tier, corroboration, extraction method, recency, and validators. Auto-publish ≥75, review queue 50–74.
- **API-gated** — Raw indicator values (IPs, domains, hashes) require an API key. Public pages show framework-level data only.
- **Community-first** — Apache 2.0, free to self-host.

## Tracked frameworks

| Family | Frameworks |
|---|---|
| `agentic_offense` | Cairn, ARTEX, Strix, PentAGI, HexStrike-AI, CyberStrikeAI, PentestCode, RedAmon, ptai |
| `ai_system_attack` | garak, PyRIT, promptfoo, Dreadnode SDK, MITRE ATLAS case studies |

## Quick start

### Prerequisites

- Docker + Docker Compose
- Python 3.12+
- [uv](https://docs.astral.sh/uv/)

### Local setup

```bash
git clone https://github.com/CovertlyOvert/midnight-monkey
cd midnight-monkey

# Install dependencies
uv pip install -e ".[dev]"

# Configure
cp .env.example .env
# Edit .env — add ANTHROPIC_API_KEY for LLM extraction (optional)

# Start Postgres
docker compose up -d db

# Run migrations
alembic upgrade head

# Load seed data
mm load-seed
mm load-sources
mm load-mitre        # downloads ATT&CK and ATLAS STIX bundles (~180 MB, cached)

# Create your first admin API key
mm issue-key --name "admin" --admin

# Run collectors (fetches GitHub repos + RSS feeds)
mm run-collectors

# Start the API server
uvicorn midnight_monkey.api.main:app --reload

# Browse to http://localhost:8000
```

### Using the API

```bash
# STIX 2.1 bundle
curl -H "Authorization: Bearer aif_<prefix>_<rest>" \
     "http://localhost:8000/feeds/stix/latest.json?min_confidence=75"

# CSV feed
curl -H "Authorization: Bearer aif_<prefix>_<rest>" \
     "http://localhost:8000/feeds/iocs.csv"

# JSON feed, incremental
curl -H "Authorization: Bearer aif_<prefix>_<rest>" \
     "http://localhost:8000/feeds/iocs.json?since=2024-01-01T00:00:00Z"
```

### TAXII credentials

TAXII 2.1 clients that support basic auth: use the API key as the password with username `mm`.

## Architecture

```
Sources                    Collectors (scheduled)
───────                    ──────────────────────
GitHub API            ─┐
PyPI / npm            ─┤
RSS (CISA, Unit 42,   ─┼─> raw_documents (content-hashed, immutable)
  Google TI, Okta,     │            │
  CSA, Mandiant)       │            ▼
MITRE ATLAS/ATT&CK    ─┘   Extraction pipeline
                            1. deterministic IOC regex + validators
                            2. LLM: classify, context, TTP mapping
                               (constrained structured output, 2-pass in Phase 2)
                            3. verbatim grounding check (hard gate)
                                      │
                                      ▼
                            Scoring + corroboration (0–100)
                                      │
                    ┌─────────────────┼─────────────────┐
                    ▼                 ▼                  ▼
              score ≥ 75       50 ≤ score < 75     score < 50
              auto-publish      review queue         stored
                    │                 │ (human approve)
                    └────────┬────────┘
                             ▼
                      Postgres (canonical)
                             │
              ┌──────────────┼─────────────────┐
              ▼              ▼                  ▼
        STIX 2.1 builder  REST API / site   Dispatcher (Phase 2)
              │                             (webhook, Slack, email)
              ▼
        TAXII 2.1 + static bundles + CSV/JSON feeds
```

## Configuration

All weights and thresholds live in [`config/scoring.yaml`](config/scoring.yaml).
Seed frameworks in [`config/seed_frameworks.yaml`](config/seed_frameworks.yaml).
Feed sources in [`config/sources.yaml`](config/sources.yaml).

## CLI reference

```
mm issue-key       --name "consumer" --scopes feed:read [--expires-days 365]
mm run-collectors  [--only github|rss]
mm load-seed       [--force]
mm load-sources
mm load-mitre      [--refresh]
mm migrate
mm stats
```

## Roadmap

| Phase | Status | Highlights |
|---|---|---|
| Phase 1 — MVP | ✅ This release | Schema, collectors, extraction, scoring, STIX/CSV feeds, API key auth, public site |
| Phase 2 | In progress (framework discovery slice 1 shipped) | Discovery jobs, two-model agreement, fork integrity, webhooks, Slack, email, TAXII 2.1. See [ROADMAP.md](ROADMAP.md) |
| Phase 3 | Planned | GCP infra, queue-based collectors, Prometheus metrics, LLM cost controls |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). The highest-value contribution right now is
adding labeled examples to the [gold set](tests/gold_set/) — even one labeled report
helps calibrate the extraction pipeline.

## Security

See [SECURITY.md](SECURITY.md) for the responsible disclosure policy and takedown process.

## License

Apache 2.0. See [LICENSE](LICENSE).
