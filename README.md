# cwe-triage

[![CI](https://github.com/stavnimrod/cwe-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/stavnimrod/cwe-triage/actions/workflows/ci.yml)

Predicts the root-cause weakness ([CWE](https://cwe.mitre.org/)) of a vulnerability from its CVE description, and flags the predictions that shouldn't be trusted.

**Status:** early development. The data pipeline and label rules are in place; the train and test splits are next.

## Why

Security teams use CWE labels to route vulnerabilities to the right owner, suggest fixes and spot recurring root causes. Many new CVEs get their labels late, and different sources label the same problem differently. Labeling them by hand is slow.

A confident wrong label is worse than no label, because it sends the issue to the wrong place and nobody checks it. This project therefore treats knowing when to say "unsure" as part of the task.

## Planned approach

1. A low-cost model predicts a CWE with a confidence score.
2. Confident predictions are returned directly.
3. Uncertain cases go to a stronger model or an agent that gathers evidence.
4. Cases that are still uncertain go to a human.

Approaches from TF-IDF to fine-tuned and frontier language models will be compared on the same time-based test set, on quality, cost and latency.

## Data

The dataset is built from NVD's yearly CVE files and MITRE's CWE catalog, about 265 MB in total:

```bash
uv run python -m cwe_triage.data.download
uv run python -m cwe_triage.data.catalog
uv run python -m cwe_triage.data.parse
```

NVD updates these files regularly, so a later download will differ slightly from the one used here (29 December 2026).

See the [data exploration](notebooks/01_eda.ipynb) and the [data and label decisions](docs/decisions/0002-data-and-labels.md).

## Development

Requires [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run pytest
uv run ruff check .
uv run ruff format --check .
```
