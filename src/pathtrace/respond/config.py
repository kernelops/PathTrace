"""Settings of the response plane, read from the environment the SAM template gives each Lambda (phase N6).

Lambda-safe: standard library only.

Nothing here has a secret in it. The OTX key is read from Secrets Manager at run time (`otx_secret_id` names
the secret, it is not the key).
"""

import os
from collections.abc import Mapping
from dataclasses import dataclass

SEVERITIES = ("low", "medium", "high", "critical")
DEFAULT_KILL_SWITCH = "/pathtrace/response/enabled"
DEFAULT_REGION = "ap-southeast-2"
LAB_IAM_PATH = "/pathtrace/"


@dataclass(frozen=True)
class Settings:
    table: str = "pathtrace-response"
    topic_arn: str = ""
    state_machine_arn: str = ""
    kill_switch_param: str = DEFAULT_KILL_SWITCH
    detections_path: str = "/opt/detections.json"
    otx_secret_id: str = ""  # "" means OTX is off; the alert simply carries no OTX context
    api_url: str = ""  # base URL of the approval API, no trailing slash
    region: str = DEFAULT_REGION
    # Resources carrying one of these `pathtrace:scope` tag values may be changed. Everything else is left
    # alone, whatever the rule says. "telemetry" is there for the trail and the Config recorder.
    scopes: tuple[str, ...] = ("lab",)
    lab_iam_path: str = LAB_IAM_PATH  # IAM users and roles under this path count as lab resources
    name_prefix: str = "pt-"  # for resources that cannot be tagged (the Config recorder)
    cooldown_seconds: int = (
        600  # one action per resource per this long, so a person and the plane do not fight
    )
    action_cap: int = 10  # at most this many automatic changes per hour, whatever the alerts say
    auto_min_severity: str = "medium"  # an `auto` rule acts only at this severity or above
    approval_timeout: int = 900  # seconds a person has to answer; silence is a denial
    metrics_namespace: str = "PathTrace/Response"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "Settings":
        e = os.environ if env is None else env
        scopes = tuple(s.strip() for s in e.get("ALLOWED_SCOPES", "lab").split(",") if s.strip())
        severity = e.get("AUTO_MIN_SEVERITY", "medium").lower()
        if severity not in SEVERITIES:
            raise ValueError(f"AUTO_MIN_SEVERITY must be one of {SEVERITIES}, not {severity!r}")
        defaults = cls()
        return cls(
            table=e.get("TABLE_NAME", defaults.table),
            topic_arn=e.get("TOPIC_ARN", ""),
            state_machine_arn=e.get("STATE_MACHINE_ARN", ""),
            kill_switch_param=e.get("KILL_SWITCH_PARAM", DEFAULT_KILL_SWITCH),
            detections_path=e.get("DETECTIONS_PATH", defaults.detections_path),
            otx_secret_id=e.get("OTX_SECRET_ID", ""),
            api_url=e.get("API_URL", "").rstrip("/"),
            region=e.get("AWS_REGION") or e.get("AWS_DEFAULT_REGION") or DEFAULT_REGION,
            scopes=scopes or ("lab",),
            lab_iam_path=e.get("LAB_IAM_PATH", LAB_IAM_PATH),
            name_prefix=e.get("NAME_PREFIX", defaults.name_prefix),
            cooldown_seconds=int(e.get("COOLDOWN_SECONDS", defaults.cooldown_seconds)),
            action_cap=int(e.get("ACTION_CAP", defaults.action_cap)),
            auto_min_severity=severity,
            approval_timeout=int(e.get("APPROVAL_TIMEOUT", defaults.approval_timeout)),
            metrics_namespace=e.get("METRICS_NAMESPACE", defaults.metrics_namespace),
        )
