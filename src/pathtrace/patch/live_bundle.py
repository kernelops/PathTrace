"""The real executor behind the dashboard's Approve and Undo buttons (phase N7, hand-off to S9).

Start the dashboard with it:

    PATHTRACE_EXECUTOR=pathtrace.patch.live_bundle:live_bundle pathtrace dashboard --workspace data/live

Every click asks for a fresh MFA code. `authenticate(code)` uses it to assume `pt-apply` for 15 minutes
(the profile in ~/.aws/config names the role, the MFA device and the source profile), so the dashboard holds
no write credentials until a person types a code, and only the lab-scoped `pt-apply` permissions after.

Undo takes either kind of record:

* one written by `Executor.apply` (a patch approved here or applied with `pathtrace apply`), reversed by the
  executor;
* one written by the response plane (N6) before it changed something on its own. Its steps carry an `action`
  and a `target`, and N6's own remediation code reverses them.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable
from typing import Any

from pathtrace.dashboard.approvals import ApprovalError, ExecutorBundle
from pathtrace.patch.executor import Executor
from pathtrace.schemas import UndoRecord

PROFILE_ENV = "PATHTRACE_APPLY_PROFILE"
DEFAULT_PROFILE = "pt-apply"
SESSION_SECONDS = 900
_CODE = re.compile(r"^\d{6}$")


class LiveExecutor:
    """Applies and undoes on live AWS once `authenticate` has given it a pt-apply session."""

    def __init__(
        self,
        profile: str = DEFAULT_PROFILE,
        region: str = "ap-southeast-2",
        *,
        assume: Callable[[str], Any] | None = None,
    ) -> None:
        self.profile = profile
        self.region = region
        self._assume = assume or self._assume_with_mfa
        self._session: Any = None

    # -- sign-in --------------------------------------------------------------------
    def authenticate(self, code: str) -> None:
        code = (code or "").strip()
        if not _CODE.match(code):
            raise ApprovalError("type the six-digit code from your MFA app")
        try:
            self._session = self._assume(code)
        except ApprovalError:
            raise
        except Exception as exc:  # noqa: BLE001 - any refusal becomes a message on the page, never a crash
            self._session = None
            raise ApprovalError(f"AWS refused the code or the role: {type(exc).__name__}") from None

    def _assume_with_mfa(self, code: str) -> Any:
        import boto3
        import botocore.session

        config = botocore.session.Session(profile=self.profile).get_scoped_config()
        role_arn, serial = config.get("role_arn"), config.get("mfa_serial")
        source = config.get("source_profile")
        if not role_arn or not serial or not source:
            raise ApprovalError(f"profile {self.profile} needs role_arn, mfa_serial and source_profile")
        sts = boto3.Session(profile_name=source).client("sts", region_name=self.region)
        creds = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="pathtrace-dashboard",
            SerialNumber=serial,
            TokenCode=code,
            DurationSeconds=SESSION_SECONDS,
        )["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=self.region,
        )

    def _signed_in(self) -> Any:
        if self._session is None:
            raise ApprovalError("sign in first: type your MFA code")
        return self._session

    # -- the Executor interface -----------------------------------------------------
    def apply(self, patch: Any) -> UndoRecord:
        return Executor(self._signed_in(), self.region).apply(patch)

    def undo(self, record: UndoRecord) -> None:
        session = self._signed_in()
        if any("action" in step and "target" in step for step in record.steps):
            self._undo_response_run(session, record)
        else:
            Executor(session, self.region).undo(record)

    def _undo_response_run(self, session: Any, record: UndoRecord) -> None:
        from pathtrace.respond.clients import Aws
        from pathtrace.respond.config import Settings
        from pathtrace.respond.remediations import undo_run

        aws = Aws(
            Settings(region=self.region),
            factory=lambda service, region: session.client(service, region_name=region),
        )
        undo_run(record.model_dump(mode="json"), aws)


def live_bundle() -> ExecutorBundle:
    """The factory `PATHTRACE_EXECUTOR` names. Profile pt-apply, or PATHTRACE_APPLY_PROFILE when set."""
    live = LiveExecutor(
        os.environ.get(PROFILE_ENV, DEFAULT_PROFILE),
        os.environ.get("AWS_REGION", "ap-southeast-2"),
    )
    return ExecutorBundle(
        executor=live,
        authenticate=live.authenticate,
        label="pt-apply on live AWS (lab resources only)",
        mfa_required=True,
    )
