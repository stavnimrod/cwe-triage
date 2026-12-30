from cwe_triage.data.catalog import CweHierarchy
from cwe_triage.labels import CISA, NVD, choose_label, is_usable_label

CNA = "cna@example.com"
HIERARCHY = CweHierarchy(
    parents={
        "CWE-74": [],
        "CWE-79": ["CWE-74"],
        "CWE-89": ["CWE-74"],
        "CWE-94": ["CWE-74"],
        "CWE-787": [],
        "CWE-121": ["CWE-787"],
    },
    shared=frozenset({"CWE-74", "CWE-79", "CWE-89", "CWE-94", "CWE-787"}),
)
COUNTS = {"CWE-74": 500, "CWE-79": 100, "CWE-94": 10}


def choose(*labels):
    return choose_label(list(labels), HIERARCHY, COUNTS)


def test_real_cwe_is_usable():
    assert is_usable_label("CWE-79") is True


def test_nvd_placeholder_labels_are_not_usable():
    assert is_usable_label("NVD-CWE-Other") is False
    assert is_usable_label("NVD-CWE-noinfo") is False


def test_empty_label_is_not_usable():
    assert is_usable_label("") is False


def test_nvd_wins_over_cisa_and_cna():
    assert choose((CNA, "CWE-94"), (CISA, "CWE-89"), (NVD, "CWE-79")) == "CWE-79"


def test_cisa_wins_over_cna():
    assert choose((CNA, "CWE-94"), (CISA, "CWE-89")) == "CWE-89"


def test_next_source_is_used_when_nvd_gives_a_placeholder():
    assert choose((NVD, "NVD-CWE-noinfo"), (CNA, "CWE-89")) == "CWE-89"


def test_specific_label_is_rolled_up():
    assert choose((CNA, "CWE-121")) == "CWE-787"


def test_specific_label_wins_even_if_the_broad_one_is_more_common():
    assert choose((CNA, "CWE-74"), (CNA, "CWE-89")) == "CWE-89"


def test_most_common_label_wins_between_unrelated_ones():
    assert choose((CNA, "CWE-94"), (CNA, "CWE-79")) == "CWE-79"


def test_no_usable_label_gives_none():
    assert choose((NVD, "NVD-CWE-Other")) is None
    assert choose() is None
