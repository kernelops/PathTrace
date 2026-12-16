"""`responses.json` for the dashboard, from the runs in the table (phase N6).

Not run in a Lambda. The dashboard's Response page reads `{"runs": [...]}` (`dashboard.inputs.ResponseRun`).
This module reads every run from DynamoDB, keeps the finished and waiting ones, and cuts each to the fields
the page knows. A run is checked with the dashboard's own model, so a field that would make the page reject
the file is found here instead.

Left out, and counted: runs still in progress (the workflow has not closed them) and replays (a replayed
event tests a rule change, it is not an incident).
"""

from dataclasses import dataclass, field
from typing import Any

from pathtrace.respond.runs import FINAL_STATUSES, to_response_run
from pathtrace.respond.store import Store


@dataclass
class Export:
    runs: list[dict[str, Any]] = field(default_factory=list)
    in_progress: int = 0
    replays: int = 0
    invalid: list[str] = field(default_factory=list)

    def document(self) -> dict[str, Any]:
        return {"runs": self.runs}


def export_runs(store: Store) -> Export:
    from pathtrace.dashboard.inputs import ResponseRun

    out = Export()
    for run in store.list_runs():
        if run.get("replay"):
            out.replays += 1
        elif run.get("status") not in FINAL_STATUSES:
            out.in_progress += 1
        else:
            shaped = to_response_run(run)
            try:
                ResponseRun.model_validate(shaped)
            except ValueError as exc:
                out.invalid.append(f"{run.get('run_id')}: {str(exc).splitlines()[0]}")
            else:
                out.runs.append(shaped)
    return out
