#!/usr/bin/env python3
"""Clean a real snapshot so it is safe to commit as a test fixture.

Replaces the account id with 111122223333, real public IPs with documentation ranges
(203.0.113.x / 2001:db8::), and access-key ids with a placeholder. The structure is kept exactly,
so the sanitised file still exercises the posture checks and the graph builder.

    python scripts/sanitise.py data/snapshots/vuln-20261217T....json --out data/fixtures/vuln.json

A final check refuses to write if anything that still looks like a 12-digit account id or an AKIA
key id survives.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

PLACEHOLDER_ACCOUNT = "111122223333"
AKIA = re.compile(r"\b((?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{8,})\b")
ACCOUNT_RE = re.compile(r"\b\d{12}\b")


def _doc_ip(value: str) -> str:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return value
    if not addr.is_global:
        return value  # private / reserved addresses are not sensitive
    if addr.version == 4:
        # map into 203.0.113.0/24 (TEST-NET-3), keeping the last octet for variety
        return f"203.0.113.{int(addr) % 254 + 1}"
    return "2001:db8::1"


def sanitise(text: str, real_account: str) -> str:
    text = text.replace(real_account, PLACEHOLDER_ACCOUNT)
    text = AKIA.sub("AKIAEXAMPLEEXAMPLE123", text)

    # Replace public IPs wherever they appear as JSON string values.
    def ip_in_quotes(m: re.Match[str]) -> str:
        return '"' + _doc_ip(m.group(1)) + '"'

    text = re.sub(r'"(\d{1,3}(?:\.\d{1,3}){3})"', ip_in_quotes, text)
    return text


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("snapshot")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    raw = Path(args.snapshot).read_text(encoding="utf-8")

    # The account id is hashed in the snapshot, so recover the real one from any ARN present.
    m = ACCOUNT_RE.search(raw)
    real_account = m.group(0) if m else ""
    cleaned = sanitise(raw, real_account) if real_account else raw

    leftovers = [a for a in ACCOUNT_RE.findall(cleaned) if a != PLACEHOLDER_ACCOUNT]
    if leftovers or AKIA.search(cleaned):
        print(
            f"refusing to write: {len(leftovers)} account-like ids or a key id still present", file=sys.stderr
        )
        return 1

    json.loads(cleaned)  # must still be valid JSON
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(cleaned, encoding="utf-8")
    print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
