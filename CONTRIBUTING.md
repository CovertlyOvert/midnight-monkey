# Contributing to Midnight Monkey

Midnight Monkey is an open source project. Contributions are welcome — bug reports, fixes,
new collectors, new extraction rules, gold set examples, and documentation.

## Getting started

```bash
git clone https://github.com/CovertlyOvert/midnight-monkey
cd midnight-monkey
uv pip install -e ".[dev]"
cp .env.example .env   # edit as needed
docker compose up -d db
alembic upgrade head
mm load-seed
mm load-sources
```

## Development workflow

```bash
# Run tests
pytest tests/ -v

# Lint
ruff check midnight_monkey/ tests/

# Type check
mypy midnight_monkey/
```

## Areas where contributions are most welcome

- **Gold set fixtures** (`tests/gold_set/fixtures/`): real threat reports with
  labeled indicators and TTPs. Even 2-3 labeled examples significantly improve
  our evaluation coverage. See `tests/gold_set/README.md` for the schema.

- **New extraction rules** (`midnight_monkey/extraction/deterministic.py`): patterns for
  Docker images, model names, API endpoint fingerprints, etc.

- **Source additions** (`config/sources.yaml`): RSS feeds from reputable
  security researchers or government sources (Tier A/B only for now).

- **Framework coverage** (`config/seed_frameworks.yaml`): new frameworks with
  verified upstream repos.

- **Bug reports**: please include the source URL (if public) and the indicator
  or TTP that was incorrectly extracted or missed.

## Security and legal constraints

Please read `SECURITY.md` before contributing. Key rules:

- Never commit API keys, tokens, or credentials.
- Do not add collectors that scrape or probe live infrastructure.
- Do not add content that hosts, embeds, or proxies exploit payloads.
- Respect source ToS: short quotes and links back only, no full article mirrors.
- If a source requires login, do not add it without discussing in an issue first.

## Pull request guidelines

- One logical change per PR.
- Tests required for new extraction rules (add a test in `tests/test_extraction.py`).
- Gold set fixtures: include source URL, your labeled `labels.json`, and a
  plain-text `report.txt` (redacted if the original is restricted).
- Commit messages: imperative mood, present tense. Example:
  `Add SHA-3 hash extraction pattern` not `Added SHA-3 hash extraction`.

## Code style

- `ruff` for linting and formatting (run `ruff check --fix midnight_monkey/ tests/`).
- Type annotations on all public functions.
- No inline comments unless the WHY is non-obvious.
- No LLM-generated docstrings in production code (they tend to be wrong).

## Questions

Open a GitHub Discussion for design questions, or an Issue for bugs and feature requests.
