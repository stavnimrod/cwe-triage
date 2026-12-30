import gzip
import hashlib
import io

import pytest

from cwe_triage.data import download

CONTENT = b'{"vulnerabilities": []}'


def fake_nvd(monkeypatch, sha256):
    """Replace urlopen so that tests never touch the network."""
    requested = []

    def fake_urlopen(url, timeout):
        requested.append(url)
        if url.endswith(".meta"):
            return io.BytesIO(f"size:23\r\nsha256:{sha256}\r\n".encode())
        return io.BytesIO(gzip.compress(CONTENT))

    monkeypatch.setattr(download, "urlopen", fake_urlopen)
    return requested


def test_parse_sha256_without_checksum_raises():
    with pytest.raises(ValueError, match="No sha256"):
        download.parse_sha256("size:23\r\n")


def test_verified_file_is_saved_and_not_downloaded_twice(tmp_path, monkeypatch):
    # NVD writes its checksums in uppercase.
    requested = fake_nvd(monkeypatch, hashlib.sha256(CONTENT).hexdigest().upper())

    path = download.download_year(2024, tmp_path)
    assert gzip.decompress(path.read_bytes()) == CONTENT
    assert len(requested) == 2

    download.download_year(2024, tmp_path)
    assert len(requested) == 2
    log = (tmp_path / download.LOG_NAME).read_text()
    assert log.count("nvdcve-2.0-2024.json.gz") == 1


def test_corrupt_download_is_not_saved_as_complete(tmp_path, monkeypatch):
    fake_nvd(monkeypatch, "0" * 64)

    with pytest.raises(ValueError, match="Checksum mismatch"):
        download.download_year(2024, tmp_path)
    assert not (tmp_path / "nvdcve-2.0-2024.json.gz").exists()
