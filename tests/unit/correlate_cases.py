"""The attack story on path P1, as events, for the correlation tests and the demo.

The handmade snapshot `data/fixtures/handmade/p1.json` has one path: the internet reaches `sg:pt-web` on 22,
which is attached to `ec2:web-server`, whose role `web-role` can read the customer bucket. These events tell
what happens on it:

1. 14:07:11  dev-priya opens SSH to the world on the web server's security group (D03).
2. 14:21:40  the web server's role credentials are used from 198.51.100.7, an address OTX lists in 12 pulses
             (D10, D11).
3. 14:22:05  those credentials read the customer bucket (D10, D11 again).
4. 14:30:00  dev-priya lists buckets from the office address (nothing fires).

Run `python -m tests.unit.correlate_cases --write` to regenerate `data/fixtures/correlation/p1_attack.json`.
A test fails when the committed file is out of date. The addresses are documentation ranges, as in the
detection samples.
"""

import functools
import json
import sys
from datetime import timedelta
from pathlib import Path
from typing import Any

from pathtrace.correlate.index import PathIndex
from pathtrace.normalise import load_snapshot, to_events
from pathtrace.paths import AttackPathEngine
from pathtrace.schemas import Event, Graph
from pathtrace.schemas import Path as AttackPath
from tests.unit.detect_cases import (
    ATTACKER_IP,
    INSTANCE_ID,
    SENSITIVE,
    T0,
    envelope,
    perm,
    record,
    role_session,
    user,
)

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "data" / "fixtures" / "correlation"
SG_ID = "sg-0a1b2c3d4e5f60718"
WEB_ROLE = role_session("web-role", INSTANCE_ID)


def story() -> list[dict[str, Any]]:
    return [
        envelope(
            record(
                "p1-open-ssh",
                "ec2.amazonaws.com",
                "AuthorizeSecurityGroupIngress",
                identity=user("dev-priya"),
                request={"groupId": SG_ID, "ipPermissions": perm(22)},
                resources=[f"arn:aws:ec2:ap-southeast-2:111122223333:security-group/{SG_ID}"],
                at=T0,
            )
        ),
        envelope(
            record(
                "p1-list-buckets",
                "s3.amazonaws.com",
                "ListBuckets",
                identity=WEB_ROLE,
                ip=ATTACKER_IP,
                read_only=True,
                at=T0 + timedelta(minutes=14, seconds=29),
            )
        ),
        envelope(
            record(
                "p1-get-object",
                "s3.amazonaws.com",
                "GetObject",
                identity=WEB_ROLE,
                ip=ATTACKER_IP,
                request={"bucketName": SENSITIVE, "key": "customers.csv"},
                resources=[f"arn:aws:s3:::{SENSITIVE}/customers.csv"],
                read_only=True,
                at=T0 + timedelta(minutes=14, seconds=54),
            )
        ),
        envelope(
            record(
                "p1-office-list",
                "s3.amazonaws.com",
                "ListBuckets",
                identity=user("dev-priya"),
                read_only=True,
                at=T0 + timedelta(minutes=22, seconds=49),
            )
        ),
    ]


SNAPSHOT = ROOT / "data" / "fixtures" / "handmade" / "p1.json"


@functools.cache
def p1() -> tuple[Graph, tuple[AttackPath, ...], PathIndex]:
    """The graph, the one attack path (P1) and its index, built from the handmade snapshot."""
    engine = AttackPathEngine(assumed_breach=[])
    graph = engine.build(load_snapshot(SNAPSHOT))
    paths = tuple(engine.find_paths(graph))
    return graph, paths, PathIndex.from_graph(paths, graph)


def story_events() -> list[Event]:
    return to_events(story())


def files() -> dict[str, str]:
    return {"p1_attack.json": json.dumps(story(), indent=2) + "\n"}


def write() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, text in files().items():
        (OUT / name).write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {len(files())} file to {OUT}")


if __name__ == "__main__":
    if "--write" in sys.argv:
        write()
    else:
        print(__doc__)
