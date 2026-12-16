#!/usr/bin/env python3
"""Summarise a scan of a real snapshot: every attack path, the targets reached, and the detail
behind the noisier checks. Use it to eyeball a live result against the answer key before running
the formal experiment (E1), which needs all three labs.

    pathtrace scan --from data/snapshots/vuln-....json --format json > /tmp/scan.json
    python scripts/inspect_scan.py /tmp/scan.json data/snapshots/vuln-....json
"""

from __future__ import annotations

import argparse
import collections
import json
from typing import Any


def _tags(item: dict[str, Any]) -> dict[str, str]:
    raw = item.get("Tags") or item.get("TagSet") or []
    if isinstance(raw, dict):
        return {str(k): str(v) for k, v in raw.items()}
    return {t.get("Key", ""): t.get("Value", "") for t in raw if isinstance(t, dict)}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("scan", help="output of: pathtrace scan --format json")
    ap.add_argument("snapshot", help="the snapshot the scan was run on")
    args = ap.parse_args()

    scan = json.loads(open(args.scan, encoding="utf-8").read())
    snap = json.loads(open(args.snapshot, encoding="utf-8").read())
    services = snap.get("services", {})
    ec2 = services.get("ec2_vpc", {})
    paths = scan.get("attack_paths", {}).get("paths") or []

    print(f"=== {len(paths)} attack paths: entry -> target (cheapest fix) ===")
    for p in sorted(paths, key=lambda x: -x.get("score", 0)):
        cut = ", ".join(f"{c['type']} {c['src']}->{c['dst']}" for c in (p.get("best_cut") or []))
        print(f"  {p.get('score', 0):5.1f}  {p.get('entry')} -> {p.get('target')}")
        print(f"         fix: {cut or '(none computed)'}")

    print("\n=== how many paths reach each target ===")
    for target, n in collections.Counter(p.get("target") for p in paths).most_common():
        print(f"  {n:2}  {target}")

    print("\n=== entry points used ===")
    for entry, n in collections.Counter(p.get("entry") for p in paths).most_common():
        print(f"  {n:2}  {entry}")

    findings = scan.get("findings") or []
    flagged = {f["resource_arn"].rsplit("/", 1)[-1] for f in findings if f.get("check_id") == "C08"}
    if flagged:
        print("\n=== security groups flagged by C08 (admin port open to the world) ===")
        for sg in ec2.get("security_groups") or []:
            if sg.get("GroupId") not in flagged:
                continue
            open_ports = []
            for perm in sg.get("IpPermissions") or []:
                cidrs = [r.get("CidrIp") for r in perm.get("IpRanges") or []]
                if "0.0.0.0/0" in cidrs:
                    open_ports.append(f"{perm.get('FromPort')}-{perm.get('ToPort')}/{perm.get('IpProtocol')}")
            tags = _tags(sg)
            print(f"  {sg.get('GroupId')}  name={sg.get('GroupName')}  vpc={sg.get('VpcId')}")
            print(
                f"      world-open: {', '.join(open_ports) or '(none)'}"
                f"   env={tags.get('pathtrace:env', '-')} planted={tags.get('pathtrace:planted', '-')}"
            )

    print("\n=== VPCs in the account ===")
    for v in ec2.get("vpcs") or []:
        tags = _tags(v)
        print(
            f"  {v.get('VpcId')}  default={v.get('IsDefault')}"
            f"  name={tags.get('Name', '-')}  env={tags.get('pathtrace:env', '-')}"
        )

    print("\n=== findings by check ===")
    for check, n in sorted(collections.Counter(f.get("check_id") for f in findings).items()):
        print(f"  {check}: {n}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
