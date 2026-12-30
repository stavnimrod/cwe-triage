"""Turn the raw yearly NVD files into two Parquet tables.

- cves.parquet: one row per CVE.
- labels.parquet: one row per CWE label, with who assigned it.

Nothing is filtered here, so later steps can decide what to keep.

Usage: uv run python -m cwe_triage.data.parse
"""

import gzip
import json
from pathlib import Path

import pandas as pd

from cwe_triage.data.download import RAW_DIR, YEARS

OUT_DIR = Path("data/processed")


def parse_cve(cve: dict) -> dict:
    """Return the CVE's row for the cves table."""
    return {
        "cve_id": cve["id"],
        "published": cve["published"],
        "last_modified": cve["lastModified"],
        "status": cve["vulnStatus"],
        "assigner": cve["sourceIdentifier"],
        "description": next(
            text["value"] for text in cve["descriptions"] if text["lang"] == "en"
        ),
    }


def parse_labels(cve: dict) -> list[dict]:
    """Return one row per CWE label. A CVE can have none, one or several."""
    return [
        {
            "cve_id": cve["id"],
            "cwe_id": text["value"],
            "source": weakness["source"],
            "type": weakness["type"],
        }
        for weakness in cve.get("weaknesses", [])
        for text in weakness["description"]
    ]


def parse_file(path: Path) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Parse one yearly file into its cves and labels tables."""
    with gzip.open(path, "rb") as file:
        cves = [item["cve"] for item in json.load(file)["vulnerabilities"]]

    cve_table = pd.DataFrame([parse_cve(cve) for cve in cves])
    for column in ("published", "last_modified"):
        cve_table[column] = pd.to_datetime(cve_table[column], format="ISO8601")

    label_table = pd.DataFrame(
        [label for cve in cves for label in parse_labels(cve)],
        columns=["cve_id", "cwe_id", "source", "type"],
    )
    return cve_table, label_table


def main() -> None:
    # Reading a fixed list of years means a missing file is an error,
    # not a silently smaller dataset.
    tables = [parse_file(RAW_DIR / f"nvdcve-2.0-{year}.json.gz") for year in YEARS]
    cves = pd.concat([cve_table for cve_table, _ in tables], ignore_index=True)
    labels = pd.concat([label_table for _, label_table in tables], ignore_index=True)

    if not cves["cve_id"].is_unique:
        raise ValueError("The same CVE appears more than once in the raw files")

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    cves.to_parquet(OUT_DIR / "cves.parquet", index=False)
    labels.to_parquet(OUT_DIR / "labels.parquet", index=False)
    print(f"{len(cves):,} CVEs and {len(labels):,} labels saved to {OUT_DIR}")


if __name__ == "__main__":
    main()
