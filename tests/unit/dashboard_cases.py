"""The demo workspace for the dashboard and the reports: three scans and what goes with them (phase S9).

`data/fixtures/demo/` is built from the synthetic lab (`tests/unit/lab_builder.py`), which stands in for
Nishant's real snapshots (handoff H3) until they exist. Everything is hand-made and sanitised:
documentation addresses, a placeholder account id, no real names.

    vuln      2026-12-02  every planted path present
    nearmiss  2026-12-05  only the decoys, which look dangerous and are not
    clean     2026-12-08  everything fixed

plus events for the vuln scan (the attack on path P1), a detection context, recorded OTX answers, hand-made
provenance for the SSH path, response runs, and a sweeper and spend file. Run
`python -m tests.unit.dashboard_cases --write` to regenerate; a test fails when the committed files are stale.
"""

import json
import shutil
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from tests.unit.detect_cases import (
    ACCOUNT,
    ATTACKER_IP,
    CONTEXT,
    LAB_IP,
    SENSITIVE,
    envelope,
    perm,
    record,
    role_session,
    user,
)
from tests.unit.lab_builder import ALL_DECOYS, ALL_PATHS
from tests.unit.remediation_cases import make_snapshot

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "data" / "fixtures" / "demo"
SCANS = {
    "vuln": (ALL_PATHS, frozenset(), datetime(2026, 12, 2, 15, 0, tzinfo=UTC)),
    "nearmiss": (frozenset(), ALL_DECOYS, datetime(2026, 12, 5, 15, 0, tzinfo=UTC)),
    "clean": (frozenset(), frozenset(), datetime(2026, 12, 8, 15, 0, tzinfo=UTC)),
}
T0 = datetime(2026, 12, 2, 14, 7, 11, tzinfo=UTC)
WEB = role_session("web-role", "i-web")
SG = "sg-web"


def dump(data: Any) -> str:
    return json.dumps(data, indent=2) + "\n"


def snapshots() -> dict[str, str]:
    out = {}
    for name, (planted, decoys, when) in SCANS.items():
        snapshot = make_snapshot(planted, decoys).model_copy(update={"collected_at": when})
        out[f"snapshots/{name}.json"] = snapshot.model_dump_json(indent=2) + "\n"
    return out


def events() -> list[dict[str, Any]]:
    """The attack on path P1: SSH is opened, then the instance's credentials are used from a listed IP."""
    return [
        envelope(
            record(
                "demo-open-ssh",
                "ec2.amazonaws.com",
                "AuthorizeSecurityGroupIngress",
                identity=user("dev-priya"),
                request={"groupId": SG, "ipPermissions": perm(22)},
                resources=[f"arn:aws:ec2:ap-southeast-2:{ACCOUNT}:security-group/{SG}"],
                at=T0,
            )
        ),
        envelope(
            record(
                "demo-list-buckets",
                "s3.amazonaws.com",
                "ListBuckets",
                identity=WEB,
                ip=ATTACKER_IP,
                read_only=True,
                at=T0 + timedelta(minutes=14, seconds=29),
            )
        ),
        envelope(
            record(
                "demo-get-object",
                "s3.amazonaws.com",
                "GetObject",
                identity=WEB,
                ip=ATTACKER_IP,
                request={"bucketName": SENSITIVE, "key": "customers.csv"},
                resources=[f"arn:aws:s3:::{SENSITIVE}/customers.csv"],
                read_only=True,
                at=T0 + timedelta(minutes=14, seconds=54),
            )
        ),
        envelope(
            record(
                "demo-office-list",
                "s3.amazonaws.com",
                "ListBuckets",
                identity=user("dev-priya"),
                ip=LAB_IP,
                read_only=True,
                at=T0 + timedelta(minutes=22, seconds=49),
            )
        ),
    ]


def context() -> dict[str, Any]:
    from dataclasses import replace

    return replace(CONTEXT, instance_ips={"i-web": frozenset({"203.0.113.25"})}).to_dict()  # type: ignore[no-any-return]


def provenance() -> dict[str, Any]:
    """Hand-made provenance for the SSH path: one confirmed edge, one inferred, two with no event."""
    stamp = T0.isoformat().replace("+00:00", "Z")
    return {
        "edges": [
            {
                "src": "internet",
                "dst": "sg:pt-web",
                "type": "reaches",
                "key": "tcp/22",
                "provenance": {
                    "confidence": "confirmed",
                    "evidence_source": "cloudtrail-s3",
                    "validated": True,
                    "event_id": record("demo-open-ssh", "ec2.amazonaws.com", "x")["eventID"],
                    "event_name": "AuthorizeSecurityGroupIngress",
                    "time": stamp,
                    "actor": f"arn:aws:iam::{ACCOUNT}:user/pathtrace/dev-priya",
                    "source_ip": LAB_IP,
                    "user_agent": "aws-cli/2.22.0",
                    "origin": "manual",
                    "drift": True,
                },
            },
            {
                "src": "sg:pt-web",
                "dst": "ec2:web-server",
                "type": "attached-to",
                "key": "shell",
                "provenance": {
                    "confidence": "unknown",
                    "reason": "created before the trail started",
                },
            },
            {
                "src": "ec2:web-server",
                "dst": "role:web-role",
                "type": "uses",
                "provenance": {
                    "confidence": "inferred",
                    "evidence_source": "config",
                    "event_id": "config-history-1",
                    "event_name": "AssociateIamInstanceProfile",
                    "time": "2026-11-18T10:02:00Z",
                    "origin": "iac",
                },
            },
        ]
    }


def _run(
    n: int,
    rule: str,
    severity: str,
    action: str,
    mode: str,
    status: str,
    resource: str,
    seconds: tuple[float, ...],
    **extra: Any,
) -> dict[str, Any]:
    t0 = T0 + timedelta(hours=n)
    times = {
        f"t{i}": (t0 + timedelta(seconds=s)).isoformat().replace("+00:00", "Z") for i, s in enumerate(seconds)
    }
    return {
        "run_id": f"run-{n}",
        "rule_id": rule,
        "severity": severity,
        "resource": resource,
        "action": action,
        "mode": mode,
        "status": status,
        **times,
        **extra,
    }


def responses() -> dict[str, Any]:
    ssh_patch = {
        "patch_id": "pt-86003668-01",
        "target_path": "path-86003668",
        "generator": "baseline",
        "rationale": "Close the world-open SSH rule on the web server's security group.",
        "ops": [
            {
                "op": "sg.revoke_ingress",
                "sg": SG,
                "protocol": "tcp",
                "port": 22,
                "to_port": 22,
                "cidr": "0.0.0.0/0",
            }
        ],
    }
    undo = {
        "patch_id": "pt-auto-4",
        "applied_at": (T0 + timedelta(hours=4, seconds=9)).isoformat().replace("+00:00", "Z"),
        "steps": [{"op": "s3.set_public_access_block", "before": {"BlockPublicAcls": False}}],
    }
    return {
        "runs": [
            _run(0, "PT-D03", "high", "revoke_sg_rule", "auto", "done", SG, (0, 1.1, 3.2, 9.4, 14.0)),
            _run(
                1,
                "PT-D01",
                "critical",
                "start_logging",
                "auto",
                "done",
                "pt-evidence-trail",
                (0, 0.9, 2.8, 7.5, 11.2),
            ),
            _run(
                2,
                "PT-D11",
                "critical",
                "revoke_sessions",
                "human",
                "awaiting_approval",
                "web-role",
                (0, 1.4, 4.1),
                patch=ssh_patch,
                detail="Instance credentials used from 198.51.100.7",
            ),
            _run(
                3,
                "PT-D06",
                "critical",
                "detach_admin_policy",
                "human",
                "denied",
                "user/ci-bot",
                (0, 212.0, 214.6),
                delivery="global",
                detail="Found by polling CloudTrail in us-east-1: IAM calls do not reach EventBridge here",
            ),
            _run(
                4,
                "PT-D04",
                "high",
                "reenable_public_access_block",
                "auto",
                "done",
                "pt-public-assets-suffix",
                (0, 1.2, 3.5, 12.8, 18.6),
                undo=undo,
            ),
            _run(
                5,
                "PT-D14",
                "high",
                "unshare_snapshot",
                "auto",
                "failed",
                "snap-0p10",
                (0, 1.3, 3.0),
                detail="AccessDenied from the responder role",
            ),
            _run(
                6,
                "PT-D05",
                "high",
                "disable_access_key",
                "human",
                "denied",
                "user/contractor",
                (0, 164.0, 167.3),
                delivery="global",
                detail="Access key created for another user, found by polling",
            ),
        ]
    }


def hygiene() -> dict[str, Any]:
    return {
        "checked_at": "2026-12-09T09:00:00Z",
        "resources": [
            {
                "type": "nat-gateway",
                "id": "nat-0a1b2c3d",
                "region": "ap-southeast-2",
                "monthly_cost_usd": 32.4,
                "note": "left over from the near-miss lab",
            },
            {
                "type": "ec2-instance",
                "id": "i-0abc123def4567890",
                "region": "ap-southeast-2",
                "monthly_cost_usd": 7.6,
                "note": "pt-web, running",
            },
            {
                "type": "kms-key",
                "id": "key-0123",
                "region": "ap-southeast-2",
                "monthly_cost_usd": 1.0,
                "note": "customer-managed key",
            },
        ],
        "spend": {
            "month_to_date_usd": 3.2,
            "budget_usd": 25.0,
            "by_service": {
                "Amazon EC2": 1.9,
                "Amazon S3": 0.12,
                "AWS Key Management Service": 0.6,
                "Amazon CloudWatch": 0.58,
            },
        },
    }


README = """# Demo workspace

Hand-made data for the dashboard and the reports, built from the synthetic lab
(`tests/unit/lab_builder.py`). It stands in for the real snapshots (handoff H3), the response runs (N6),
the sweeper (N1) and provenance (N5) until those exist. Nothing here came from AWS.

    streamlit run src/pathtrace/dashboard/app.py          # opens on this folder
    pathtrace report --workspace data/fixtures/demo --out reports

| Path | What it is |
|---|---|
| `snapshots/vuln.json` | the lab with all twelve planted paths (2026-12-02) |
| `snapshots/nearmiss.json` | the decoys only, which look dangerous and are not (2026-12-05) |
| `snapshots/clean.json` | everything fixed (2026-12-08) |
| `events/vuln.json` | the attack on path P1: SSH opened, instance credentials used from a listed address |
| `context.json`, `otx/` | what the detection rules need, and recorded OTX answers (hand-made) |
| `provenance/vuln.json` | hand-made provenance for the SSH path |
| `responses.json` | six response runs, one waiting for approval (Response page) |
| `hygiene.json` | what the sweeper found and the spend |
| `replay.yaml` | normal use of the lab, for the verifier |

Regenerate with `python -m tests.unit.dashboard_cases --write`.
"""


def files() -> dict[str, str]:
    out = snapshots()
    out["events/vuln.json"] = dump(events())
    out["context.json"] = dump(context())
    out["provenance/vuln.json"] = dump(provenance())
    out["responses.json"] = dump(responses())
    out["hygiene.json"] = dump(hygiene())
    out["replay.yaml"] = (ROOT / "data" / "fixtures" / "replay" / "lab.yaml").read_text(encoding="utf-8")
    for source in sorted((ROOT / "data" / "fixtures" / "otx").glob("*.json")):
        out[f"otx/{source.name}"] = source.read_text(encoding="utf-8")
    out["README.md"] = README
    return out


def write() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    for name, text in files().items():
        target = OUT / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {len(files())} files to {OUT}")


if __name__ == "__main__":
    if "--write" in sys.argv:
        write()
    else:
        print(__doc__)
