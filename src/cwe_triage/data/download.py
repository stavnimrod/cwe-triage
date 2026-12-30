"""Download the yearly NVD CVE files once, as the fixed dataset for all experiments.

Usage: uv run python -m cwe_triage.data.download [--years 2024 2025]
"""

import argparse
import gzip
import hashlib
import shutil
from datetime import UTC, datetime
from pathlib import Path
from urllib.request import urlopen

BASE_URL = "https://nvd.nist.gov/feeds/json/cve/2.0"
# Fixed, so a later run never adds a new year. 2002 also holds the older CVE IDs.
YEARS = range(2002, 2027)
RAW_DIR = Path("data/raw/nvd/yearly")
LOG_NAME = "downloads.csv"
TIMEOUT_SECONDS = 60


def parse_sha256(meta_text: str) -> str:
    """Return the checksum listed in an NVD .meta file, in lowercase."""
    for line in meta_text.splitlines():
        key, _, value = line.partition(":")
        if key == "sha256":
            return value.strip().lower()
    raise ValueError("No sha256 line in the .meta file")


def sha256_of_gzip_content(path: Path) -> str:
    """Return the SHA-256 of the uncompressed content, which is what NVD lists."""
    with gzip.open(path, "rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def download_year(year: int, out_dir: Path) -> Path:
    """Download and verify one yearly file. Skip it if it is already there."""
    name = f"nvdcve-2.0-{year}"
    target = out_dir / f"{name}.json.gz"
    if target.exists():
        return target

    out_dir.mkdir(parents=True, exist_ok=True)
    with urlopen(f"{BASE_URL}/{name}.meta", timeout=TIMEOUT_SECONDS) as response:
        meta_text = response.read().decode()

    # Use the final name only after the check passes, so an interrupted
    # download is never mistaken for a complete file.
    partial = out_dir / f"{name}.json.gz.part"
    with (
        urlopen(f"{BASE_URL}/{name}.json.gz", timeout=TIMEOUT_SECONDS) as response,
        partial.open("wb") as file,
    ):
        shutil.copyfileobj(response, file)

    if sha256_of_gzip_content(partial) != parse_sha256(meta_text):
        raise ValueError(f"Checksum mismatch for {year}. Run the download again.")

    (out_dir / f"{name}.meta").write_text(meta_text)
    partial.rename(target)
    with (out_dir / LOG_NAME).open("a") as log:
        log.write(f"{target.name},{datetime.now(UTC).isoformat(timespec='seconds')}\n")
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description="Download the yearly NVD CVE files.")
    parser.add_argument(
        "--years",
        type=int,
        nargs="+",
        default=list(YEARS),
        help="years to download (default: all)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=RAW_DIR,
        help=f"folder to save to (default: {RAW_DIR})",
    )
    args = parser.parse_args()

    for year in args.years:
        path = download_year(year, args.out_dir)
        print(f"{path} ({path.stat().st_size / 1e6:.1f} MB)")


if __name__ == "__main__":
    main()
