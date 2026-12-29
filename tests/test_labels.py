from cwe_triage.labels import is_usable_label


def test_real_cwe_is_usable():
    assert is_usable_label("CWE-79") is True


def test_nvd_placeholder_labels_are_not_usable():
    assert is_usable_label("NVD-CWE-Other") is False
    assert is_usable_label("NVD-CWE-noinfo") is False


def test_empty_label_is_not_usable():
    assert is_usable_label("") is False
