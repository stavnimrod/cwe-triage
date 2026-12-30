"""Read the CWE hierarchy and map specific CWEs to a shared level.

Usage (downloads the catalog): uv run python -m cwe_triage.data.catalog
"""

import hashlib
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path
from urllib.request import urlopen

# A fixed version, so the hierarchy can't change between experiments.
CATALOG_URL = "https://cwe.mitre.org/data/xml/cwec_v5.1.xml.zip"
CATALOG_SHA256 = "e04ddb2205652ad60d85116333e20b88f136229b9207b34b6b43dcff15257a56"
CATALOG_PATH = Path("data/raw/cwe/cwec_v5.1.xml.zip")
XML_NAMESPACE = "{http://cwe.mitre.org/cwe-8}"

FULL_VIEW = "1000"  # Every weakness, arranged by parent and child.
SHARED_VIEW = "1003"  # MITRE's short list for labeling published CVEs.


@dataclass(frozen=True)
class CweHierarchy:
    parents: dict[str, list[str]]  # Every weakness, with its direct parents.
    shared: frozenset[str]  # The CWEs in the shared view.

    def ancestors(self, cwe_id: str) -> list[str]:
        """Return all parents, grandparents and so on, nearest first."""
        found: list[str] = []
        queue = [cwe_id]
        while queue:
            for parent in self.parents.get(queue.pop(0), []):
                if parent not in found:
                    found.append(parent)
                    queue.append(parent)
        return found

    def roll_up(self, cwe_id: str) -> str | None:
        """Map a CWE to the shared level, or to None if it is too broad.

        A specific CWE with no parent in the shared view is returned unchanged.
        """
        if cwe_id in self.shared:
            return cwe_id
        if cwe_id not in self.parents:  # A category, not a weakness.
            return None
        for ancestor in self.ancestors(cwe_id):
            if ancestor in self.shared:
                return ancestor
        if any(cwe_id in self.ancestors(shared_id) for shared_id in self.shared):
            return None  # It sits above the shared level, such as CWE-284.
        return cwe_id


def parse_hierarchy(xml: bytes) -> CweHierarchy:
    """Build the hierarchy from the catalog's XML."""
    root = ET.fromstring(xml)
    parents: dict[str, list[str]] = {}
    shared: set[str] = set()

    for weakness in root.iter(f"{XML_NAMESPACE}Weakness"):
        cwe_id = f"CWE-{weakness.get('ID')}"
        links = [
            link
            for link in weakness.iter(f"{XML_NAMESPACE}Related_Weakness")
            if link.get("Nature") == "ChildOf"
        ]
        # sorted() puts the main parent first and keeps the others in order.
        links = sorted(links, key=lambda link: link.get("Ordinal") != "Primary")
        parents[cwe_id] = [
            f"CWE-{link.get('CWE_ID')}"
            for link in links
            if link.get("View_ID") == FULL_VIEW
        ]
        if any(link.get("View_ID") == SHARED_VIEW for link in links):
            shared.add(cwe_id)

    # The top level of the shared view is listed on the view itself.
    for view in root.iter(f"{XML_NAMESPACE}View"):
        if view.get("ID") == SHARED_VIEW:
            for member in view.iter(f"{XML_NAMESPACE}Has_Member"):
                shared.add(f"CWE-{member.get('CWE_ID')}")

    return CweHierarchy(parents, frozenset(shared))


def load_hierarchy(path: Path = CATALOG_PATH) -> CweHierarchy:
    """Read the hierarchy from the downloaded catalog."""
    with zipfile.ZipFile(path) as archive:
        return parse_hierarchy(archive.read(archive.namelist()[0]))


def main() -> None:
    if not CATALOG_PATH.exists():
        with urlopen(CATALOG_URL, timeout=60) as response:
            content = response.read()
        if hashlib.sha256(content).hexdigest() != CATALOG_SHA256:
            raise ValueError("The catalog doesn't match the expected checksum")
        CATALOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        CATALOG_PATH.write_bytes(content)

    hierarchy = load_hierarchy()
    print(f"{len(hierarchy.parents)} weaknesses, {len(hierarchy.shared)} in the view")


if __name__ == "__main__":
    main()
