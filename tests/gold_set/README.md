# Gold Set Evaluation Harness

A gold set of real threat reports with hand-labeled indicators, TTPs, and sectors.
Used to evaluate extraction precision, recall, and hallucination rate.

## Target metrics (spec §11)

| Metric | Target |
|---|---|
| Indicator precision (auto-published) | ≥ 0.98 |
| TTP precision | ≥ 0.90 |
| Hallucination reject rate | 0 for grounded indicators |
| Calibration: published ≥75 → correct | ≥ 95% |

## Adding labeled examples

Each fixture is a directory under `fixtures/` with:
- `report.txt` — the source document (plain text)
- `labels.json` — hand-labeled ground truth

### `labels.json` schema

```json
{
  "source_url": "https://example.com/report",
  "source_tier": "A",
  "framework_slug": "cairn",
  "indicators": [
    {
      "type": "ipv4",
      "value": "203.0.113.42",
      "class": "campaign",
      "should_extract": true,
      "notes": "C2 IP explicitly named in report"
    }
  ],
  "ttps": [
    {
      "matrix": "attack",
      "technique_id": "T1059",
      "should_map": true
    }
  ],
  "sectors": ["finance"]
}
```

Set `"should_extract": false` for values that appear in the text but should NOT be
extracted (e.g., benign domains, private IPs) — these test the validator path.

## Running the evaluation

```bash
python -m pytest tests/gold_set/test_gold_set.py -v
```

The test prints a summary table with per-fixture and aggregate metrics.
Metrics are also written to `tests/gold_set/results/latest.json` for CI tracking.
