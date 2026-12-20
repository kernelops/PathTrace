"""The web UI's server: a Starlette app that serves the built React UI and a JSON API over a workspace.

    python -m pathtrace.web --workspace data/fixtures/demo --port 8501

* `app`        `create_app(...)`: one workspace, one approval gate, one lock, one token
* `security`   Host check, Origin and token check for writes, security headers
* `routes`     the API (every route reads; Approve, Deny and Undo are the only writes)
* `payloads/`  what each page shows, built from `pathtrace.dashboard.views` and the workspace
* `serve`      runs the app with uvicorn on 127.0.0.1 only

Nothing here calls AWS. The one code path that can change an account is `Approvals.approve` and
`Approvals.undo` in `pathtrace.dashboard.approvals`, with the executor named by `PATHTRACE_EXECUTOR`.
"""
