"""Cut the ATT&CK Enterprise STIX bundle down to the techniques that apply to AWS (platform IaaS).

`subset_from_stix` is a pure function: a parsed STIX 2.1 bundle in, a plain dict out. The download and the
file writing live in `scripts/build_attack_data.py`, so this module never touches the network.
"""

import re
from collections.abc import Iterable
from typing import Any

SOURCE_NAME = "mitre-attack"
MAX_DESCRIPTION = 400
_CITATION = re.compile(r"\s*\(Citation: [^)]*\)")
_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
_TAG = re.compile(r"</?code>")


def _dead(obj: dict[str, Any]) -> bool:
    return bool(obj.get("revoked")) or bool(obj.get("x_mitre_deprecated"))


def _ref(obj: dict[str, Any]) -> dict[str, Any]:
    for ref in obj.get("external_references", []):
        if ref.get("source_name") == SOURCE_NAME and ref.get("external_id"):
            return ref
    return {}


def clean_description(text: str, limit: int = MAX_DESCRIPTION) -> str:
    """The first paragraph, with citation markers removed and markdown links reduced to their text."""
    paragraphs = [p for p in re.split(r"\n\s*\n", text.strip()) if p.strip()]
    first = paragraphs[0] if paragraphs else ""
    first = _CITATION.sub("", first)
    first = _LINK.sub(r"\1", first)
    first = _TAG.sub("", first)
    first = " ".join(first.split())
    if len(first) > limit:
        first = first[: limit - 1].rstrip() + "…"
    return first


def subset_from_stix(
    bundle: dict[str, Any],
    *,
    platform: str,
    keep: Iterable[str] = (),
    url: str = "",
    sha256: str = "",
    generated_at: str = "",
) -> dict[str, Any]:
    """Tactics in matrix order and the techniques that list `platform` or whose id is in `keep`.

    Revoked and deprecated objects are skipped even when named in `keep`: a mapping to one of them is a
    mistake to fix, not something to carry along. A sub-technique whose parent is not itself on the
    platform brings the parent along, so every `parent` in the output exists in the output.
    """
    keep = set(keep)
    objects = [o for o in bundle.get("objects", []) if isinstance(o, dict)]
    collection = next((o for o in objects if o.get("type") == "x-mitre-collection"), {})
    marking = next((o for o in objects if o.get("type") == "marking-definition"), {})
    by_id = {o["id"]: o for o in objects if "id" in o}

    tactic_objects = {
        o["x_mitre_shortname"]: o for o in objects if o.get("type") == "x-mitre-tactic" and not _dead(o)
    }
    order: list[str] = []
    for matrix in (o for o in objects if o.get("type") == "x-mitre-matrix"):
        for ref in matrix.get("tactic_refs", []):
            tactic = by_id.get(ref)
            if tactic and tactic.get("x_mitre_shortname") and tactic["x_mitre_shortname"] not in order:
                order.append(tactic["x_mitre_shortname"])
    order += [s for s in tactic_objects if s not in order]
    rank = {shortname: i for i, shortname in enumerate(order)}

    patterns: dict[str, dict[str, Any]] = {}
    for obj in objects:
        if obj.get("type") != "attack-pattern" or _dead(obj):
            continue
        tid = _ref(obj).get("external_id")
        if tid:
            patterns[tid] = obj

    chosen = {
        tid for tid, obj in patterns.items() if platform in obj.get("x_mitre_platforms", []) or tid in keep
    }
    for tid in list(chosen):
        parent = tid.split(".")[0]
        if "." in tid and parent in patterns:
            chosen.add(parent)

    techniques = []
    for tid in sorted(chosen):
        obj = patterns[tid]
        phases = {
            p["phase_name"]
            for p in obj.get("kill_chain_phases", [])
            if p.get("kill_chain_name") == SOURCE_NAME and p.get("phase_name")
        }
        techniques.append(
            {
                "id": tid,
                "name": obj.get("name", ""),
                "tactics": sorted(phases, key=lambda s: (rank.get(s, len(rank)), s)),
                "parent": tid.split(".")[0] if "." in tid else None,
                "platforms": sorted(obj.get("x_mitre_platforms", [])),
                "url": _ref(obj).get("url", ""),
                "description": clean_description(obj.get("description", "")),
            }
        )

    tactics = []
    for shortname in order:
        obj = tactic_objects.get(shortname)
        if obj is None:
            continue
        ref = _ref(obj)
        tactics.append(
            {
                "id": ref.get("external_id", ""),
                "shortname": shortname,
                "name": obj.get("name", ""),
                "url": ref.get("url", ""),
            }
        )

    return {
        "source": {
            "name": collection.get("name", "Enterprise ATT&CK"),
            "version": collection.get("x_mitre_version", ""),
            "spec_version": collection.get("x_mitre_attack_spec_version", collection.get("spec_version", "")),
            "modified": collection.get("modified", ""),
            "url": url,
            "sha256": sha256,
            "copyright": marking.get("definition", {}).get("statement", ""),
            "generated_at": generated_at,
        },
        "tactics": tactics,
        "techniques": techniques,
    }
