"""C19: the AWS Config recorder is not enabled.

Reads `logging.config_recorders`: one entry per recorder, with `recording` merged in from the
recorder status. In this project Config is off by default and switched on only for provenance
experiments, so this finding is expected most of the time.
"""

from collections.abc import Iterator

from pathtrace.posture.engine import Hit, ScanContext, check


@check("C19")
def config_recorder_off(ctx: ScanContext) -> Iterator[Hit]:
    recorders = ctx.require("logging", "config_recorders")
    if not any(r.get("recording") is True for r in recorders):
        yield Hit(
            ctx.account_scope,
            {"recorders": [{"name": r.get("name"), "recording": r.get("recording")} for r in recorders]},
        )
