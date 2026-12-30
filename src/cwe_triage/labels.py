from collections.abc import Mapping

from cwe_triage.data.catalog import CweHierarchy

# NVD placeholders that don't name a weakness, plus the empty label.
UNUSABLE_LABELS = frozenset({"NVD-CWE-Other", "NVD-CWE-noinfo", ""})

NVD = "nvd@nist.gov"
CISA = "134c704f-9b21-4f2e-91b3-4a467353bcc0"
SOURCE_RANK = {NVD: 0, CISA: 1}
CNA_RANK = 2  # Every other source: the organizations that publish CVEs.


def is_usable_label(label: str) -> bool:
    """Return True if the label names a real weakness."""
    return label not in UNUSABLE_LABELS


def choose_label(
    labels: list[tuple[str, str]],
    hierarchy: CweHierarchy,
    class_counts: Mapping[str, int],
) -> str | None:
    """Choose one training label from a CVE's (source, cwe_id) pairs.

    Use the best-ranked source that has a usable label. If that source gives
    several, prefer the more specific one, then the more common one.
    class_counts must come from training data only.
    """
    by_rank: dict[int, set[str]] = {}
    for source, cwe_id in labels:
        shared_id = hierarchy.roll_up(cwe_id) if is_usable_label(cwe_id) else None
        if shared_id is not None:
            rank = SOURCE_RANK.get(source, CNA_RANK)
            by_rank.setdefault(rank, set()).add(shared_id)

    if not by_rank:
        return None

    candidates = by_rank[min(by_rank)]
    too_broad = {parent for cwe in candidates for parent in hierarchy.ancestors(cwe)}
    # Sorting first makes the result the same on every run if counts are equal.
    return max(sorted(candidates - too_broad), key=lambda cwe: class_counts.get(cwe, 0))
