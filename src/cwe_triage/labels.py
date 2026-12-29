# NVD placeholders that don't name a weakness, plus the empty label.
UNUSABLE_LABELS = frozenset({"NVD-CWE-Other", "NVD-CWE-noinfo", ""})


def is_usable_label(label: str) -> bool:
    """Return True if the label names a real weakness."""
    return label not in UNUSABLE_LABELS
