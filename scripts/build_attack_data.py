"""Rebuild rules/mitre/attack-iaas.json from MITRE's official ATT&CK Enterprise STIX file.

    python scripts/build_attack_data.py

The one place this project needs the network for ATT&CK: the STIX file (about 55 MB) is downloaded into a
temporary folder, never into the repository, and cut down to the techniques that apply to AWS (platform
IaaS) plus every technique named in `rules/mitre/*.yml` and `rules/detections/*.yml`.
"""

import hashlib
import json
import re
import sys
import tempfile
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))

from pathtrace.mitre.build import subset_from_stix  # noqa: E402

VERSION = "20.1"
URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/"
    f"enterprise-attack-{VERSION}.json"
)
OUT = REPO / "rules" / "mitre" / "attack-iaas.json"
TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?")


def _walk(node: object) -> set[str]:
    """Every value under a `technique` key, and every item under an `also` key, in a loaded YAML tree."""
    found: set[str] = set()
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "technique" and isinstance(value, str):
                found.add(value)
            elif key == "also" and isinstance(value, list):
                found.update(v for v in value if isinstance(v, str))
            else:
                found |= _walk(value)
    elif isinstance(node, list):
        for item in node:
            found |= _walk(item)
    return found


def named_techniques() -> set[str]:
    """Every technique id a mapping table or a detection rule uses (not the ones its notes mention)."""
    found: set[str] = set()
    for pattern in ("rules/mitre/*.yml", "rules/detections/*.yml"):
        for path in sorted(REPO.glob(pattern)):
            found |= _walk(yaml.safe_load(path.read_text(encoding="utf-8")))
    return {t for t in found if TECHNIQUE.fullmatch(t)}


def main() -> int:
    keep = named_techniques()
    with tempfile.TemporaryDirectory(prefix="attack-") as tmp:
        target = Path(tmp) / f"enterprise-attack-{VERSION}.json"
        with urllib.request.urlopen(URL, timeout=120) as response:  # noqa: S310 (a fixed https URL)
            target.write_bytes(response.read())
        raw = target.read_bytes()
    bundle = json.loads(raw)
    data = subset_from_stix(
        bundle,
        platform="IaaS",
        keep=keep,
        url=URL,
        sha256=hashlib.sha256(raw).hexdigest(),
        generated_at=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )
    if data["source"]["version"] != VERSION:
        print(f"expected ATT&CK {VERSION}, the file says {data['source']['version']}", file=sys.stderr)
        return 1
    missing = sorted(keep - {t["id"] for t in data["techniques"]})
    if missing:
        print(f"named in the rules but missing, revoked or deprecated in ATT&CK: {missing}", file=sys.stderr)
        return 1
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"wrote {OUT.relative_to(REPO)}: {len(data['techniques'])} techniques, {len(data['tactics'])} tactics"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
