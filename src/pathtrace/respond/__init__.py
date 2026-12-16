"""AWS response plane: Lambda handlers packaged by SAM.
Phase N6 (Nishant; the code that runs offline was written by Suneesh). See docs/build.md Phase 6 and
`respond/README.md`.

Import the submodule you need. Everything here runs in a Lambda, except `export` and `template`, which the
`pathtrace respond` commands use on a laptop:

    config.py        settings from the environment
    clients.py       boto3 clients, the clock
    store.py         the one DynamoDB table (alerts, undo, cooldown, approvals, OTX, path index)
    runs.py          the run document and its five timestamps
    actions.py       what each rule's response means, and the target an event names
    remediations.py  the ten allowlisted changes, with scope, cooldown, cap and undo
    decision.py      act, ask, or record
    safeguards.py    the kill switch
    metrics.py       MTTD and MTTR
    otx.py           the DynamoDB OTX cache and the key from Secrets Manager
    messages.py      the emails
    runtime.py       what a handler needs, built once per container
    pipeline.py      from an event to a running workflow (ingest and the poller)
    steps.py         one function per workflow step
    handlers/        the Lambda entry points, one line each
    undo.py          reverse a run from its stored undo record
    export.py        `responses.json` and the MTTD and MTTR summary
    template.py      the EventBridge rules in `infra/response/template.yaml`
"""
