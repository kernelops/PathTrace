# PathTrace Makefile
# Local targets (anyone): install, test, lint, fmt, dashboard
# AWS targets (Nishant only): up, down, seed, telemetry-up, config-on/off, response-up, scan, attack, verify, sweep
# Most AWS targets start working as their phase is built. See docs/build.md, Appendix.

ENV ?= vuln
GEN ?= baseline
PROFILE ?=         # empty = use the credentials in this shell (. scripts/reader_env.sh). Or PROFILE=pt-reader
PROFILE_ARG = $(if $(PROFILE),--profile $(PROFILE),)
TFARGS ?=          # extra Terraform flags, e.g. make up ENV=clean TFARGS="-var enable_rds=true"
PY  ?= python3

.PHONY: help install test lint fmt typecheck dashboard \
        plan up down seed telemetry-up telemetry-plan telemetry-down config-on config-off validate-logs response-up \
        collect scan provenance attack verify sweep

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

dashboard:     ## run the Streamlit dashboard (phase S9)
	streamlit run src/pathtrace/dashboard/app.py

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

response-up:   ## deploy the response plane (SAM)
	cd infra/response && sam build && sam deploy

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

verify:        ## propose and verify a fix: make verify PATH_ID=P1 GEN=baseline|agent
	pathtrace verify --path $(PATH_ID) --generator $(GEN)

sweep:         ## list anything still billing; fails if something is left
	pathtrace sweep $(PROFILE_ARG) --region ap-southeast-2
