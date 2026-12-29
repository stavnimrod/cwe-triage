# cwe-triage

[![CI](https://github.com/stavnimrod/cwe-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/stavnimrod/cwe-triage/actions/workflows/ci.yml)

Predicts the root-cause weakness ([CWE](https://cwe.mitre.org/)) of a vulnerability from its CVE description, and flags the predictions that shouldn't be trusted.

**Status:** early development. The repository and automated checks are in place; the data pipeline is next.

## Why

Security teams use CWE labels to route vulnerabilities to the right owner, suggest fixes and spot recurring root causes. Many new CVEs have missing or inconsistent labels, and labeling them by hand is slow.

A confident wrong label is worse than no label, because it sends the issue to the wrong place and nobody checks it. This project therefore treats knowing when to say "unsure" as part of the task.

## Planned approach

1. A low-cost model predicts a CWE with a confidence score.
2. Confident predictions are returned directly.
3. Uncertain cases go to a stronger model or an agent that gathers evidence.
4. Cases that are still uncertain go to a human.

Approaches from TF-IDF to fine-tuned and frontier language models will be compared on the same time-based test set, on quality, cost and latency.

## Development

Requires [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run pytest
uv run ruff check .
uv run ruff format --check .
```
