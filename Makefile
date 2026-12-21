# PathTrace Makefile
# Local targets (anyone): install, test, lint, fmt, dashboard, ui-install, ui-build, ui-dev, ui-check
# AWS targets (Nishant only): up, down, seed, telemetry-up, config-on/off, response-up, collect, scan, attack, fix, verify, apply, undo, sweep
# Most AWS targets start working as their phase is built. See docs/build.md, Appendix.

ENV ?= vuln
GEN ?= baseline
PATCH ?=           # patch JSON file for `make verify` / `make apply`
UNDO ?=            # undo-record JSON file for `make undo`
AWS ?=             # set AWS=1 to add AWS's live second opinion (checks V5/V6) to fix/verify
PROFILE ?=         # empty = use the credentials in this shell (. scripts/reader_env.sh). Or PROFILE=pt-reader
PROFILE_ARG = $(if $(PROFILE),--profile $(PROFILE),)
AWS_ARG = $(if $(AWS),--aws $(if $(PROFILE),--aws-profile $(PROFILE),),)
# V3 needs normal use to test against. Use the rendered local copy (scripts/render_replay.sh) when it exists.
REPLAY ?= $(if $(wildcard labs/replay_manual.local.yaml),labs/replay_manual.local.yaml,)
REPLAY_ARG = $(if $(REPLAY),--replay $(REPLAY),)
TOP ?= 5          # how many of the riskiest paths `make fix` works on; TOP=all for every path (slow)
TOP_ARG = $(if $(filter all,$(TOP)),--all,--top $(TOP))
SPEND ?=           # SPEND=1 adds this month's spend to data/hygiene.json (one $0.01 Cost Explorer call)
SPEND_ARG = $(if $(SPEND),--spend,)
TFARGS ?=          # extra Terraform flags, e.g. make up ENV=clean TFARGS="-var enable_rds=true"
PY  ?= python3

.PHONY: help install test lint fmt typecheck dashboard live-dashboard ui-install ui-build ui-dev ui-check \
        plan up down seed telemetry-up telemetry-plan telemetry-down config-on config-off validate-logs response-up check-patterns \
        collect scan provenance attack fix verify apply undo sweep

help:
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-14s %s\n", $$1, $$2}'

# ---------- local ----------
install:       ## create .venv and install the project with dev tools
	$(PY) -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]" && pre-commit install

test:          ## lint + unit tests (offline, no AWS)
	ruff check src tests
	pytest

lint:          ## lint only
	ruff check src tests

fmt:           ## auto-format
	ruff format src tests
	ruff check --fix src tests

typecheck:     ## mypy
	mypy

dashboard:     ## run the web dashboard on the demo data at http://127.0.0.1:8501 (--legacy for Streamlit)
	pathtrace dashboard

live-dashboard: ## dashboard on YOUR lab results (data/live), with Approve/Undo on live AWS via pt-apply + MFA
	scripts/make_live_workspace.sh
	pathtrace precompute --workspace data/live
	PATHTRACE_EXECUTOR=pathtrace.patch.live_bundle:live_bundle pathtrace dashboard --workspace data/live

ui-install:    ## install the web UI's npm packages (needs Node 22)
	cd ui && npm ci
ui-build:      ## build the web UI into src/pathtrace/web/static (committed)
	cd ui && npm run build
ui-dev:        ## web UI dev server with hot reload (start the API too: python -m pathtrace.web)
	cd ui && npm run dev
ui-check:      ## web UI lint, type check, tests and build
	cd ui && npm run check
# ---------- AWS (Nishant) ----------
plan:          ## preview the lab: make plan ENV=clean|vuln|nearmiss   (needs: . scripts/deployer_env.sh)
	scripts/tf_backend.sh infra/lab lab/$(ENV).tfstate
	cd infra/lab && terraform init -reconfigure -backend-config=backend.hcl -input=false && terraform plan -var-file=envs/$(ENV).tfvars $(TFARGS)

up:            ## build the lab: make up ENV=clean|vuln|nearmiss   (needs: . scripts/deployer_env.sh)
	scripts/tf_backend.sh infra/lab lab/$(ENV).tfstate
	cd infra/lab && terraform init -reconfigure -backend-config=backend.hcl -input=false && terraform apply -var-file=envs/$(ENV).tfvars $(TFARGS)

down:          ## destroy the lab. Run it with the same ENV you built.
	scripts/tf_backend.sh infra/lab lab/$(ENV).tfstate
	cd infra/lab && terraform init -reconfigure -backend-config=backend.hcl -input=false && terraform destroy -var-file=envs/$(ENV).tfvars $(TFARGS)
	@echo "Lab destroyed. (The sweeper that lists leftovers arrives in phase N4.)"

seed:          ## load synthetic data into the currently-built lab
	$(PY) infra/lab/seed/seed.py

telemetry-up:  ## CloudTrail, evidence bucket, Athena. Add Flow Logs: TFARGS="-var lab_vpc_id=$$(cd infra/lab && terraform output -raw vpc_id)"
	scripts/tf_backend.sh infra/telemetry telemetry/terraform.tfstate
	cd infra/telemetry && terraform init -reconfigure -backend-config=backend.hcl -input=false && terraform apply $(TFARGS)

telemetry-plan: ## preview the telemetry stack
	scripts/tf_backend.sh infra/telemetry telemetry/terraform.tfstate
	cd infra/telemetry && terraform init -reconfigure -backend-config=backend.hcl -input=false && terraform plan $(TFARGS)

telemetry-down: ## destroy the telemetry stack
	scripts/tf_backend.sh infra/telemetry telemetry/terraform.tfstate
	cd infra/telemetry && terraform init -reconfigure -backend-config=backend.hcl -input=false && terraform destroy $(TFARGS)

config-on:     ## start the AWS Config recorder (costs money while on)
	cd infra/telemetry && terraform apply -var config_enabled=true $(TFARGS)

config-off:    ## stop the AWS Config recorder
	cd infra/telemetry && terraform apply -var config_enabled=false $(TFARGS)

validate-logs: ## check log integrity; days back, default 2: make validate-logs TFARGS=7
	scripts/validate_logs.sh $(TFARGS)

response-up:   ## deploy the response plane (SAM): make response-up SAMARGS="--parameter-overrides AlertEmail=you@example.com"
	PY=$(PY) scripts/build_layer.sh
	cd infra/response && sam build && sam deploy $(SAMARGS)
check-patterns: ## test every EventBridge rule pattern with AWS's matcher (needs AWS credentials)
	PY=$(PY) scripts/check_patterns.sh

collect:       ## read the live account: . scripts/reader_env.sh && make collect ENV=vuln
	pathtrace collect $(PROFILE_ARG) --region ap-southeast-2 --env $(ENV) --out data/snapshots

provenance:    ## trace who created each attack-path edge for ENV (live AWS evidence)
	@latest=$$(ls -t data/snapshots/$(ENV)-*.json 2>/dev/null | head -1); \
	if [ -z "$$latest" ]; then echo "no snapshot for ENV=$(ENV); run: make collect ENV=$(ENV)"; exit 1; fi; \
	trail=$$(cd infra/telemetry && terraform output -raw trail_arn 2>/dev/null); \
	pathtrace provenance --from "$$latest" $(PROFILE_ARG) --region ap-southeast-2 \
	  --trail-arn "$$trail" --validate-days 2 --out data/provenance/$(ENV).json

scan:          ## posture checks + attack paths on the newest snapshot for ENV (offline)
	@latest=$$(ls -t data/snapshots/$(ENV)-*.json 2>/dev/null | head -1); \
	if [ -z "$$latest" ]; then echo "no snapshot for ENV=$(ENV); run: make collect ENV=$(ENV)"; exit 1; fi; \
	echo "scanning $$latest"; pathtrace scan --from "$$latest" --env $(ENV)

attack:        ## run an attack script: make attack SCENARIO=P1
	bash attacks/$(SCENARIO).sh

fix:           ## verified fixes for the TOP (5) riskiest paths of ENV's newest snapshot (AWS=1: live V5/V6)
	@latest=$$(ls -t data/snapshots/$(ENV)-*.json 2>/dev/null | head -1); \
	if [ -z "$$latest" ]; then echo "no snapshot for ENV=$(ENV); run: make collect ENV=$(ENV)"; exit 1; fi; \
	echo "fixing $$latest"; pathtrace fix --from "$$latest" $(TOP_ARG) --out data/bundles $(REPLAY_ARG) $(AWS_ARG)

verify:        ## verify a patch file against ENV's snapshot: make verify PATCH=patch.json [AWS=1]
	@test -n "$(PATCH)" || { echo "give a patch: make verify PATCH=path/to/patch.json"; exit 1; }
	@latest=$$(ls -t data/snapshots/$(ENV)-*.json 2>/dev/null | head -1); \
	if [ -z "$$latest" ]; then echo "no snapshot for ENV=$(ENV); run: make collect ENV=$(ENV)"; exit 1; fi; \
	pathtrace verify --from "$$latest" --patch $(PATCH) --out data/bundles $(REPLAY_ARG) $(AWS_ARG)

apply:         ## apply an APPROVED patch to AWS as pt-apply: make apply PATCH=patch.json (needs pt-apply creds)
	@test -n "$(PATCH)" || { echo "give a patch: make apply PATCH=path/to/patch.json"; exit 1; }
	pathtrace apply --patch $(PATCH) $(PROFILE_ARG) --region ap-southeast-2 --yes

undo:          ## reverse an applied patch from its undo record: make undo UNDO=data/undo/<patch_id>.json
	@test -n "$(UNDO)" || { echo "give an undo record: make undo UNDO=data/undo/<patch_id>.json"; exit 1; }
	pathtrace apply --undo $(UNDO) $(PROFILE_ARG) --region ap-southeast-2 --yes

sweep:         ## list anything still billing; fails if something is left
	pathtrace sweep $(PROFILE_ARG) --region ap-southeast-2 --out data/hygiene.json $(SPEND_ARG)
