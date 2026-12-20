"""The Alerts page: alerts with their ATT&CK techniques, the sessions they belong to, re-scored paths."""

from typing import Any

from pathtrace.dashboard import views
from pathtrace.dashboard.workspace import Workspace
from pathtrace.detect.rules import load_rules
from pathtrace.mitre.data import load_attack
from pathtrace.mitre.mapping import techniques_for_alert


def build(ws: Workspace, name: str) -> dict[str, Any]:
    data = views.alerts(ws, name)
    attack = load_attack()
    base = {
        "scan": name,
        "available": data["available"],
        "reason": data.get("reason"),
        "tactic_lanes": [{"shortname": s, "name": n} for s, n in attack.tactic_names.items()],
    }
    if not data["available"]:
        return {**base, "alerts": [], "paths": [], "sessions": [], "skipped": [], "events": 0}
    rules = {r.id: r for r in load_rules()}
    alerts = []
    for index, alert in enumerate(data["alerts"]):
        rule = rules.get(alert["rule_id"])
        techniques = techniques_for_alert(
            {"rule_id": alert["rule_id"], "attack_technique": alert["technique"]}
        )
        alerts.append(
            {
                **alert,
                "id": index,
                "techniques": techniques,
                "also": [t for t in techniques if t["id"] != alert["technique"]],
                "tactic": rule.attack.tactic if rule else None,
                "action": rule.response.action if rule else None,
                "mode": rule.response.mode if rule else None,
                "delivery": rule.delivery if rule else None,
            }
        )
    return {**base, **{k: v for k, v in data.items() if k not in ("alerts",)}, "alerts": alerts}
