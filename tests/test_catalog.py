from cwe_triage.data.catalog import parse_hierarchy

# A small piece of the real hierarchy: 284 > 862, and 119 > 787 > 121.
CATALOG_XML = b"""
<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-8">
  <Weakness ID="284"/>
  <Weakness ID="862">
    <Related_Weakness Nature="ChildOf" CWE_ID="284" View_ID="1000"/>
  </Weakness>
  <Weakness ID="119"/>
  <Weakness ID="787">
    <Related_Weakness Nature="ChildOf" CWE_ID="119" View_ID="1000"/>
    <Related_Weakness Nature="ChildOf" CWE_ID="119" View_ID="1003"/>
  </Weakness>
  <Weakness ID="121">
    <Related_Weakness Nature="ChildOf" CWE_ID="787" View_ID="1000"/>
  </Weakness>
  <Weakness ID="451"/>
  <View ID="1003">
    <Has_Member CWE_ID="119"/>
    <Has_Member CWE_ID="862"/>
  </View>
</Weakness_Catalog>
"""

HIERARCHY = parse_hierarchy(CATALOG_XML)


def test_ancestors_are_listed_nearest_first():
    assert HIERARCHY.ancestors("CWE-121") == ["CWE-787", "CWE-119"]


def test_specific_cwe_rolls_up_to_nearest_shared_parent():
    assert HIERARCHY.roll_up("CWE-121") == "CWE-787"


def test_shared_cwe_is_unchanged():
    assert HIERARCHY.roll_up("CWE-787") == "CWE-787"


def test_too_broad_cwe_and_category_are_rejected():
    assert HIERARCHY.roll_up("CWE-284") is None
    assert HIERARCHY.roll_up("CWE-264") is None


def test_specific_cwe_outside_the_shared_view_is_kept():
    assert HIERARCHY.roll_up("CWE-451") == "CWE-451"
