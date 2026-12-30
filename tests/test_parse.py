import gzip
import json

from cwe_triage.data.parse import parse_file


def make_cve(cve_id, **extra):
    return {
        "id": cve_id,
        "published": "2024-03-27T08:15:39.840",
        "lastModified": "2026-06-17T07:23:22.547",
        "vulnStatus": "Modified",
        "sourceIdentifier": "vendor@example.com",
        "descriptions": [
            {"lang": "es", "value": "Inyección SQL"},
            {"lang": "en", "value": "SQL injection"},
        ],
        **extra,
    }


def make_weakness(source, type_, *cwe_ids):
    return {
        "source": source,
        "type": type_,
        "description": [{"lang": "en", "value": cwe_id} for cwe_id in cwe_ids],
    }


def parse(tmp_path, *cves):
    path = tmp_path / "raw.json.gz"
    data = {"vulnerabilities": [{"cve": cve} for cve in cves]}
    path.write_bytes(gzip.compress(json.dumps(data).encode()))
    return parse_file(path)


def test_cve_row_has_english_description_and_real_dates(tmp_path):
    cves, _ = parse(tmp_path, make_cve("CVE-2024-1"))

    row = cves.iloc[0]
    assert row["description"] == "SQL injection"
    assert row["published"].year == 2024


def test_every_label_keeps_its_source(tmp_path):
    weaknesses = [
        make_weakness("vendor@example.com", "Secondary", "CWE-74", "CWE-89"),
        make_weakness("nvd@nist.gov", "Primary", "CWE-89"),
    ]
    _, labels = parse(tmp_path, make_cve("CVE-2024-1", weaknesses=weaknesses))

    assert labels[["cwe_id", "source"]].values.tolist() == [
        ["CWE-74", "vendor@example.com"],
        ["CWE-89", "vendor@example.com"],
        ["CWE-89", "nvd@nist.gov"],
    ]


def test_cve_without_labels_is_kept(tmp_path):
    cves, labels = parse(tmp_path, make_cve("CVE-2024-1"))

    assert len(cves) == 1
    assert labels.empty
