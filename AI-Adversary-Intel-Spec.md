# AI Adversary Intel Feed: Build Spec (for Claude Code)

Working name: `aif` (AI adversary feed). Owner: Ankit. Status: pre-MVP.

## 0. Instructions to the coding agent

- Build in the phases in section 9. Finish and test Phase 1 before starting Phase 2.
- Python 3.12, FastAPI, Postgres 16 (+pgvector later), `stix2` library, `httpx`, `pydantic` v2, `pytest`. Use `uv` for deps. Docker Compose for local dev.
- Every module gets tests. Extraction and confidence code gets a gold-set test (section 11).
- Never fetch or store malware, exploit payloads, or weaponized prompts. Store hashes, URLs, identifiers, and short evidence quotes only.
- Ask before adding any new paid dependency or any source that requires login.

## 0.1 Decisions already made

- All feeds require an API key from day one: STIX bundles, TAXII, CSV/JSON, and the data API. No anonymous access to any of them.
- The website is public. Public pages show framework-level information only: description, family, status, TTPs (ATT&CK/ATLAS IDs), targeted sectors, related resources, and indicator counts with confidence distribution. Raw indicator values (IPs, domains, hashes, fingerprints) and evidence quotes appear only through keyed feeds, so the gate is not bypassed by scraping the site.
- "RTX" in earlier discussion means **ARTEX**. It is in the seed list.

## 1. Goal

A hosted service that:

1. Tracks agentic offensive frameworks and AI-attack tooling in use by real actors and red teams.
2. Extracts indicators (IOCs), TTPs, targeted sectors, and related resources, each with provenance and a confidence score.
3. Publishes them in generic, SIEM-ingestable formats: STIX 2.1 bundles, TAXII 2.1, CSV/JSON, plus webhook, Slack, and email push.
4. Runs continuously with minimal human work. Humans only review the uncertain middle.

## 2. Scope: what counts as a "framework"

Two families. Track both, tag them differently (`family` field).

| Family | Meaning | Examples (seed, each needs verification by the collector) |
|---|---|---|
| `agentic_offense` | Autonomous or semi-autonomous AI agents used to attack ordinary targets (web apps, networks) | Cairn, ARTEX, Strix, PentAGI, HexStrike-AI, CyberStrikeAI, PentestCode, RedAmon, pentest-ai (`ptai`) |
| `ai_system_attack` | Tooling that attacks AI/LLM systems themselves (jailbreak, prompt injection, model extraction, poisoning) | garak, PyRIT, promptfoo, Dreadnode SDK, plus ATLAS case studies |

Notes from current reporting that shape the design:

- Cairn, ARTEX, PentAGI, HexStrike and CyberStrikeAI are named in vendor and government reporting as used by attackers (Okta, CISA via secondary coverage, Google, Unit 42).
- Strix appears as the discovery agent in at least one reported attack stack (Gambit, via the CSA research note).
- These are legitimate or dual-use open-source projects. The code itself is not an IOC. The detectable things are listed in section 3.
- ARTEX was reportedly forked 12,000+ times before the developer withdrew it. Forks persist after takedown, so the collector must track forks, not just the upstream repo.
- Strix has many forks and mirrors under other accounts. Fork integrity checking (section 5.5) matters.

Discovery (so it finds frameworks nobody told it about):

- GitHub search on topics and keywords: `pentest-agent`, `ai-pentest`, `autonomous-pentesting`, `agentic offensive`, `llm red team`, `mcp security tools`. Rank new repos by star velocity and fork growth over 7 days.
- PyPI and npm: new packages whose names or descriptions match the same terms.
- Vendor and government reports (feeds in section 4) that name a tool the registry does not know yet. An unknown tool name in a Tier A report creates a `framework_candidate` for review.

## 3. What an "indicator" means here

Do not pretend every framework has classic IOCs. Three classes, stored separately:

1. **Tool artifacts** (`class=artifact`): repo URLs, release tags, release asset hashes, PyPI/npm package names, Docker image names and digests, fork lineage. Used for inventory and supply-chain detection. Source: the platforms' own APIs, so confidence is high.
2. **Behavioral and exposure fingerprints** (`class=fingerprint`): default panel paths, UI titles, default ports, HTTP headers, User-Agent strings, LLM API call patterns, model names seen in campaigns (for example abliterated model variants). Only from published reports. Always attach the report quote.
3. **Campaign indicators** (`class=campaign`): IPs, domains, URLs, file hashes tied to a named campaign or operator in a report. Short half-life, needs corroboration.

Also store, not as indicators:

- **TTPs**: map to MITRE ATT&CK and MITRE ATLAS technique IDs.
- **Sightings**: framework X used against sector Y, date, source. This answers "which industry".
- **Resources**: links to reports, advisories, detection rules, blog posts.

## 4. Architecture

```
 Sources                    Collectors (scheduled)
 ───────                    ──────────────────────
 GitHub API (repos,   ─┐
  releases, forks)      │
 PyPI / npm / HF API   ─┤
 RSS: CISA, Unit 42,   ─┼─> raw_documents (immutable, content-hashed)
  Google TI, Okta,      │            │
  CSA, vendor blogs     │            ▼
 MITRE ATLAS/ATT&CK    ─┘   Extraction pipeline
 STIX data                  1. deterministic IOC regex + validators
                            2. LLM: classify, context, sector, TTP mapping
                               (constrained, grounded, 2-pass)
                            3. grounding check (value must exist in source)
                                      │
                                      ▼
                            Scoring + corroboration engine
                                      │
                    ┌─────────────────┼──────────────────┐
                    ▼                 ▼                  ▼
              score >= 75       50 <= score < 75     score < 50
              auto-publish      review queue         stored, not published
                    │                 │ (human approve)
                    └────────┬────────┘
                             ▼
                      Postgres (canonical)
                             │
              ┌──────────────┼───────────────────────┐
              ▼              ▼                       ▼
        STIX 2.1 builder  REST API / website    Dispatcher
              │                                (webhook, Slack, email)
              ▼
        TAXII 2.1 server + static bundles + CSV/JSON feeds
```

## 5. Hallucination control and confidence

Principle: the LLM is never the source of an indicator value. It only classifies and explains things that deterministic code already found in the text.

### 5.1 Rules

1. **Deterministic extraction first.** Use regex and `ioc-finder` (or equivalent) for IPs, domains, URLs, hashes, CVEs, package names. Handle defanged forms (`hxxp`, `[.]`) and refang.
2. **Verbatim grounding.** An indicator is accepted only if its normalized value appears in the normalized source text. LLM output that fails this is dropped and logged as a `hallucination_reject`.
3. **Constrained TTP mapping.** Load ATLAS and ATT&CK technique IDs from their STIX bundles at startup. The LLM must pick from that enum using structured output. It must also return `evidence_quote`, which must be a substring of the source. No quote or no match means no mapping.
4. **Two-pass agreement.** Run extraction and mapping with two different models (or one model, two prompts at different temperatures). Keep only agreed items for auto-publish. Disagreements go to the review queue.
5. **Validators.** Reject RFC1918 and reserved IPs, known-benign allowlist (github.com, vendor domains, cloud provider ranges, the report publisher's own domains), malformed hashes, sinkholes. Flag shared infrastructure (CDNs) as low value.
6. **No inference of attribution.** Actor attribution is copied from the source with a quote, never generated.
7. **Retractions.** If a source is updated or corrected, re-extract and mark removed items `revoked=true` in STIX.

### 5.2 Confidence score

Stored 0-100, emitted as the STIX `confidence` property.

```python
# scoring.py
def score(ind) -> int:
    if not ind.grounded:          # hard gate
        return 0
    src = {"A": 1.0, "B": 0.7, "C": 0.4, "D": 0.2}[ind.best_source_tier]
    corr = {0: 0.0, 1: 0.3, 2: 0.7}.get(ind.independent_sources, 1.0)
    extract = {"regex_verbatim": 1.0,
               "llm_verbatim_2model": 0.7,
               "llm_verbatim_1model": 0.4}[ind.extraction_mode]
    rec = recency_decay(ind.last_seen, HALF_LIFE_DAYS[ind.type])
    valid = 1.0 if ind.validators_passed else 0.0
    raw = 0.35*src + 0.25*corr + 0.20*extract + 0.10*rec + 0.10*valid
    return round(100 * raw)

HALF_LIFE_DAYS = {"ipv4": 30, "domain": 90, "url": 60,
                  "sha256": 365, "package": 365, "fingerprint": 180}
```

Source tiers: A = government, MITRE, vendor threat intel teams, the project's own repo or release. B = reputable researcher blogs, major news with named primary source. C = aggregators, social media. D = unknown.

Corroboration counts independent sources only. Deduplicate syndicated copies by canonical URL, content hash, and publisher family.

Tuning knob: all weights and thresholds live in `config/scoring.yaml`. The gold-set evaluation (section 11) decides the thresholds, not guesswork.

### 5.3 Provenance on every object

Each STIX object carries `external_references` (source URL, retrieval date), `created_by_ref` (your identity object), `confidence`, and custom properties `x_aif_evidence_quote`, `x_aif_extraction_mode`, `x_aif_source_tier`. Consumers can filter on these.

### 5.4 TLP and handling

Public feed gets `TLP:CLEAR` marking-definition on everything. Items derived from licensed or restricted sources are not republished verbatim; link only.

### 5.5 Fork integrity (framework-specific feature)

For each tracked framework, record upstream release asset hashes and the file-tree hash at tagged releases. For forks and mirrors, compute the same and flag divergence from upstream (new network calls, changed install scripts, extra dependencies). Publish as an `artifact` observation with the diff summary. Do not label a fork malicious without evidence; label it `diverges_from_upstream`.

## 6. Data model (Postgres)

```sql
create table sources (
  id serial primary key, name text, url text unique,
  tier char(1) check (tier in ('A','B','C','D')),
  kind text,            -- rss | github | pypi | npm | hf | stix | manual
  poll_minutes int default 360, enabled bool default true
);

create table raw_documents (
  id bigserial primary key, source_id int references sources,
  url text, canonical_url text, content_sha256 text unique,
  fetched_at timestamptz default now(), published_at timestamptz,
  text_body text, meta jsonb
);

create table frameworks (
  id serial primary key, slug text unique, name text,
  family text check (family in ('agentic_offense','ai_system_attack')),
  upstream_repo text, status text,      -- active | archived | withdrawn | candidate
  first_seen timestamptz, notes text
);

create table framework_artifacts (       -- class=artifact
  id bigserial primary key, framework_id int references frameworks,
  kind text,                              -- repo | fork | release_asset | pypi | npm | docker
  identifier text, sha256 text, parent_id bigint, observed_at timestamptz,
  diverges_from_upstream bool, divergence_summary text
);

create table indicators (
  id bigserial primary key,
  class text check (class in ('fingerprint','campaign')),
  type text, value text, value_norm text,
  framework_id int references frameworks,
  first_seen timestamptz, last_seen timestamptz,
  confidence int, status text default 'candidate', -- candidate|published|rejected|revoked
  extraction_mode text, grounded bool,
  unique (type, value_norm, framework_id)
);

create table evidence (                   -- provenance, many per indicator/ttp/sighting
  id bigserial primary key, subject_table text, subject_id bigint,
  document_id bigint references raw_documents,
  quote text, offset_start int, offset_end int, model text, model_version text
);

create table ttp_mappings (
  id bigserial primary key, framework_id int references frameworks,
  matrix text check (matrix in ('attack','atlas')), technique_id text,
  confidence int, status text default 'candidate'
);

create table sightings (                  -- answers "which industry"
  id bigserial primary key, framework_id int references frameworks,
  sector text, region text, observed_on date, actor_label text,
  document_id bigint references raw_documents, confidence int
);

create table review_queue (
  id bigserial primary key, subject_table text, subject_id bigint,
  reason text, created_at timestamptz default now(), decided_by text, decision text
);

create table subscriptions (
  id serial primary key, channel text check (channel in ('webhook','slack','email')),
  target text, secret text, filter jsonb,  -- e.g. {"min_confidence":75,"class":["campaign"]}
  enabled bool default true
);

create table deliveries (
  id bigserial primary key, subscription_id int references subscriptions,
  bundle_id text, status text, attempts int, last_error text, sent_at timestamptz
);
```

## 7. STIX 2.1 mapping

| Our object | STIX object |
|---|---|
| Framework | `tool` (with `x_aif_family`), or `malware` only if a source explicitly classifies a fork as malicious |
| Technique mapping | `attack-pattern` with ATT&CK/ATLAS `external_references`, plus `relationship` `uses` from tool |
| Indicator | `indicator` with STIX pattern, `valid_from`, `valid_until` (from half-life), `confidence` |
| Observed activity | `sighting` or `observed-data`, plus `relationship` |
| Targeted sector | `identity` with `sectors`, `relationship` `targets` |
| Operator or campaign label | `intrusion-set` or `campaign`, only as stated by the source |
| Source reports | `report` with `object_refs`, `external_references` |
| Retractions | `revoked: true` on the object |

Pattern examples: `[ipv4-addr:value = '203.0.113.7']`, `[file:hashes.'SHA-256' = '<hash>']`, `[url:value = 'http://...']`.

Use deterministic IDs (`uuid5` from type+value+framework) so repeated runs update the same object instead of duplicating.

## 8. Delivery

1. **TAXII 2.1 server**: start with `medallion` (Python, MemoryStore or MongoDB backend); move to a Postgres-backed implementation in Phase 3. Collections: `all`, `high-confidence`, `artifacts`, `campaign`.
2. **Authenticated feeds** (works with any SIEM that can poll a URL and send a header): `/feeds/stix/latest.json`, `/feeds/iocs.csv`, `/feeds/iocs.json`, with `?min_confidence=` and `?since=`. Auth is `Authorization: Bearer <key>` (also accept `X-API-Key`). Support conditional requests (`ETag`, `If-None-Match`) so pollers stay cheap.
3. **Webhook**: POST a STIX bundle, header `X-AIF-Signature: sha256=<HMAC of body with subscription secret>`, `X-AIF-Timestamp`, retries with exponential backoff, dead-letter table. Receivers must verify signature and reject timestamps older than 5 minutes.
4. **Slack**: incoming webhook with a compact Block Kit message (framework, new indicator count, top TTPs, confidence, link to detail page). Do not paste raw IOCs into Slack by default; link to the page.
5. **Email**: daily or weekly digest per subscription filter; immediate mail only for new `agentic_offense` frameworks or confidence >= 90 campaign indicators.
6. Later: MISP export, Sigma/YARA stubs generated from fingerprints (reviewed, never auto-published).

## 9. Phases

### Phase 1: MVP (target: one weekend)

- Postgres schema above (subset: sources, raw_documents, frameworks, indicators, evidence, ttp_mappings).
- Collectors: GitHub (repo metadata, releases, forks count) for the seed list; RSS for 6-8 Tier A sources; MITRE ATLAS and ATT&CK STIX loaded as reference data.
- Extraction: regex + grounding check + constrained TTP mapping. Single model is fine.
- API key auth (see section 10.1): `api_keys` table, key issuance CLI, auth middleware, per-key rate limit, usage log.
- Output: STIX bundle + CSV served by the API behind key auth. No public object-storage URLs.
- Minimal public site: framework list and detail pages (TTPs, sectors, resources, counts, confidence distribution) with no raw indicator values. A "Get API access" page for key requests. Review queue and admin UI sit behind admin auth.
- Acceptance: a Cairn-related vendor report in the corpus yields grounded indicators with quotes, ATT&CK/ATLAS mappings with evidence, and zero ungrounded values across the gold set.

### Phase 2: iteration

- Discovery jobs (GitHub search, PyPI, npm, star-velocity ranking, candidate framework queue).
- Two-model agreement, review queue UI (approve / reject / edit), scoring config.
- Fork integrity checks.
- Webhook + Slack + email dispatchers with filters and HMAC signing.
- TAXII 2.1 via `medallion`.
- Sector sightings extraction and sector filters.

### Phase 3: production

- Postgres-backed TAXII (authenticated with the same keys), key rotation workflow, expiry enforcement, anomaly alerts on key usage, full audit log.
- Queue-based collectors (Celery or arq + Redis), per-source backoff, robots/ToS compliance flags.
- Observability: Prometheus metrics (extraction reject rate, hallucination_reject count, review backlog, delivery failures), structured logs, alerting on collector failure.
- LLM cost controls: cache by content hash, truncate/segment documents, budget per day, model fallback.
- Infra as code (Terraform), AWS ECS Fargate or equivalent, RDS, S3 + CloudFront, secrets in Secrets Manager.
- Retention and takedown process.

## 10. Security and legal guardrails

- The service is an attractive target and a possible abuse vector. API keys per consumer, least privilege, WAF, no public write endpoints.
- Treat all fetched content as untrusted input. **Prompt injection risk is real here**: threat reports and READMEs can contain text aimed at LLM pipelines. The extraction LLM gets no tools, no network, no secrets; its output is schema-validated and grounded before use.
- Do not host payloads, working exploit code, or ready-to-run attack prompts. Hashes, URLs, and short evidence quotes only.
- Respect source ToS and copyright: short quotes, link back, no mirroring of full articles. Prefer APIs and RSS over scraping.
- Do not publish personal data about operators beyond what a Tier A source states.
- Exposed agent dashboards were a recurring finding in reporting. Do not scan the internet for them or probe them. Ingest only what published reports state.
- Expect takedown or correction requests from project authors. Keep a `status` and revocation path.

### 10.1 API key design

```sql
create table api_keys (
  id serial primary key,
  name text,                         -- consumer label
  prefix text unique,                -- first 8 chars, shown in UI and logs
  key_hash text,                     -- sha256 of full key; never store plaintext
  scopes text[],                     -- feed:read, taxii:read, admin, subscribe
  min_confidence_floor int default 0,-- per-consumer ceiling on what they can see
  rate_limit_per_min int default 120,
  expires_at timestamptz, revoked_at timestamptz,
  created_at timestamptz default now(), last_used_at timestamptz
);

create table api_key_usage (
  key_id int references api_keys, ts timestamptz default now(),
  path text, status int, ip inet
);
```

- Generate keys with `secrets.token_urlsafe(32)` and a readable prefix (`aif_xxxxxxxx_...`). Show the full key once at creation.
- Compare hashes with `hmac.compare_digest`. Return identical 401 responses for unknown, expired, and revoked keys.
- Keys are scoped. Webhook subscription management needs `subscribe`. Admin and review-queue actions need `admin` and should also require a second factor on the web UI.
- TAXII 2.1 clients that support only basic auth: accept the key as the password with a fixed username.
- Rate limit per key (Redis token bucket from Phase 2, in-process before that). Log every request to `api_key_usage`; alert on a key suddenly pulling the full corpus or appearing from new IP ranges.
- Keys never go in query strings, only headers, so they stay out of access logs.

## 11. Evaluation

- Build a gold set of 30-50 real reports (Cairn, ARTEX, PentAGI, HexStrike, Strix-related) with hand-labeled indicators, TTPs, sectors.
- Metrics, tracked in CI on every prompt or model change: indicator precision (target >= 0.98 for auto-published), indicator recall, TTP precision, hallucination_reject rate, calibration (published items at confidence >= 75 should be correct >= 95% of the time).
- Pin model versions and prompts in config; log model + prompt hash in `evidence`.

## 12. Open questions for Ankit

1. ~~Public or gated?~~ Decided: gated by API key (section 0.1).
2. Do you want ATT&CK-only mapping for non-AI-specific behavior, or ATLAS-first? (Spec assumes both.)
3. Which SIEM do you test against first? (Spec assumes generic TAXII + CSV.)
4. Review queue: just you, or invite trusted reviewers?
