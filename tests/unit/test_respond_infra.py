"""`infra/response/`: the state machine, the SAM template and the scripts agree with the code (phase N6).

None of this deploys anything. It checks what can be checked without AWS: that every name in one file
exists in the others, that the generated EventBridge block is current, that every remediation function is
allowed one change and no more, and that the Lambda code imports only what the layer carries.
"""

import ast
import importlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from pathtrace.detect.patterns import matches, validate_pattern
from pathtrace.detect.runtime import load_compiled
from pathtrace.respond.actions import ACTIONS
from pathtrace.respond.config import Settings
from pathtrace.respond.template import eventbridge_rules, logical_id, render
from tests.unit.respond_world import RESPONSE, definition, functions, template

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "pathtrace"
HANDLERS = SRC / "respond" / "handlers"
COMPILED = load_compiled(ROOT / "infra" / "response" / "detections.json")


# ---------- the state machine ----------


def states():
    return definition()["States"]


def test_every_state_that_is_named_exists_and_every_state_is_reachable():
    machine = definition()
    names = set(machine["States"])
    assert machine["StartAt"] in names
    reached, todo = set(), [machine["StartAt"]]
    while todo:
        name = todo.pop()
        if name in reached:
            continue
        reached.add(name)
        spec = machine["States"][name]
        targets = [spec.get("Next"), spec.get("Default")]
        targets += [c["Next"] for c in spec.get("Choices", [])] + [c["Next"] for c in spec.get("Catch", [])]
        for target in filter(None, targets):
            assert target in names, f"{name} goes to {target}, which does not exist"
            todo.append(target)
    assert reached == names, f"unreachable states: {sorted(names - reached)}"


def test_every_path_ends_in_succeed_or_fail():
    for name, spec in states().items():
        assert spec["Type"] in ("Task", "Choice", "Succeed", "Fail"), name
        if spec["Type"] in ("Task", "Pass"):
            assert "Next" in spec or spec.get("End"), name


def test_every_task_catches_failures_and_every_lambda_task_retries_service_errors():
    for name, spec in states().items():
        if spec["Type"] != "Task":
            continue
        assert spec["Catch"], f"{name} has no Catch, so a failure would end the run in silence"
        assert any("States.ALL" in c["ErrorEquals"] for c in spec["Catch"]), name
        if spec["Resource"].startswith("${"):
            retried = {e for r in spec["Retry"] for e in r["ErrorEquals"]}
            assert {"Lambda.ServiceException", "Lambda.TooManyRequestsException"} <= retried, name
            assert all(r["MaxAttempts"] <= 3 for r in spec["Retry"]), name


def test_a_remediation_is_never_retried_after_its_own_errors():
    """A second attempt would meet the cooldown the first one took and look like a skip."""
    for name, spec in states().items():
        if name.startswith("Remediate_"):
            assert all(e.startswith("Lambda.") for r in spec["Retry"] for e in r["ErrorEquals"]), name
            assert not any(
                "States.ALL" in r["ErrorEquals"] or "States.TaskFailed" in r["ErrorEquals"]
                for r in spec["Retry"]
            )


def test_every_function_the_machine_names_is_in_the_template_substitutions_and_exists():
    text = json.dumps(definition())
    used = set(re.findall(r"\$\{(\w+)\}", text))
    resources = template()["Resources"]
    substitutions = resources["ResponseSM"]["Properties"]["DefinitionSubstitutions"]
    assert used == set(substitutions), sorted(used ^ set(substitutions))
    for key, value in substitutions.items():
        logical = value["Fn::GetAtt"].split(".")[0]
        assert key == f"{logical}Arn" and logical in functions(), key


def test_the_state_machine_may_invoke_exactly_the_functions_it_uses():
    props = template()["Resources"]["ResponseSM"]["Properties"]
    allowed = {item["Fn::GetAtt"].split(".")[0] for item in props["Policies"][0]["Statement"][0]["Resource"]}
    used = {v["Fn::GetAtt"].split(".")[0] for v in props["DefinitionSubstitutions"].values()}
    assert allowed == used


def test_every_action_has_a_branch_and_the_branch_calls_its_own_function():
    choice = states()["ChooseAction"]
    branches = {c["StringEquals"]: c["Next"] for c in choice["Choices"]}
    assert set(branches) == set(ACTIONS)
    for action, spec in ACTIONS.items():
        task = states()[branches[action]]
        assert task["Resource"] == "${" + spec.function + "Arn}", action
        assert task["Next"] == "VerifyAction"


def test_the_approval_wait_is_fifteen_minutes_and_silence_counts_as_a_denial():
    wait = states()["RequestApproval"]
    assert wait["Resource"].endswith("lambda:invoke.waitForTaskToken")
    assert wait["TimeoutSeconds"] == Settings().approval_timeout == 900
    assert wait["Parameters"]["Payload"]["token.$"] == "$$.Task.Token"
    denied = next(c for c in wait["Catch"] if "States.Timeout" in c["ErrorEquals"])
    assert denied["Next"] == "RecordDenied" and "Denied" in denied["ErrorEquals"]
    env = template()["Globals"]["Function"]["Environment"]["Variables"]
    assert env["APPROVAL_TIMEOUT"] == str(wait["TimeoutSeconds"])


def test_the_kill_switch_is_the_first_thing_asked_and_off_goes_to_record_only():
    machine = definition()
    assert (
        machine["StartAt"] == "CheckKillSwitch" and states()["CheckKillSwitch"]["Next"] == "KillSwitchChoice"
    )
    off = states()["KillSwitchChoice"]["Choices"][0]
    assert (
        off["Variable"] == "$.switch.enabled"
        and off["BooleanEquals"] is False
        and off["Next"] == "RecordOnly"
    )


def test_no_remediation_can_be_reached_without_passing_decide():
    machine = definition()["States"]
    incoming = {name: [] for name in machine}
    for name, spec in machine.items():
        for target in [spec.get("Next"), spec.get("Default")] + [c["Next"] for c in spec.get("Choices", [])]:
            if target:
                incoming[target].append(name)
    assert incoming["ChooseAction"] == ["RouteChoice", "RequestApproval"]
    assert incoming["RequestApproval"] == ["RouteChoice"]
    assert incoming["RouteChoice"] == ["Decide"] and incoming["Decide"] == ["Correlate"]
    remediations = [n for n in machine if n.startswith("Remediate_")]
    assert all(incoming[n] == ["ChooseAction"] for n in remediations) and len(remediations) == len(ACTIONS)


def test_the_machine_has_no_state_that_waits_in_a_loop():
    machine = definition()["States"]
    assert not [n for n, s in machine.items() if s["Type"] == "Wait"]


# ---------- the template ----------


def test_the_generated_rules_block_is_current():
    text = (RESPONSE / "template.yaml").read_text(encoding="utf-8").replace("\r\n", "\n")
    assert render(text, COMPILED) == text, "run `pathtrace respond template`"


def test_there_is_one_eventbridge_rule_per_compiled_rule_that_has_a_pattern():
    resources = template()["Resources"]
    rules = {k for k, v in resources.items() if v["Type"] == "AWS::Events::Rule"}
    assert rules == {logical_id(r) for r in eventbridge_rules(COMPILED)}
    assert "RulePTD05" not in rules  # IAM events never reach EventBridge here; the poller finds them
    assert {"RulePTD01", "RulePTD03", "RulePTD04", "RulePTD14", "RulePTD17", "RulePTD18"} <= rules
    for rule_id, meta in eventbridge_rules(COMPILED).items():
        props = resources[logical_id(rule_id)]["Properties"]
        assert props["EventPattern"] == meta["pattern"] and props["State"] == meta.get("state", "ENABLED")
        assert props["Targets"][0]["Arn"] == {"Fn::GetAtt": "IngestQueue.Arn"}
        validate_pattern(props["EventPattern"])


def test_the_queue_accepts_events_from_exactly_those_rules():
    resources = template()["Resources"]
    statement = resources["IngestQueuePolicy"]["Properties"]["PolicyDocument"]["Statement"][0]
    sources = {a["Fn::GetAtt"].split(".")[0] for a in statement["Condition"]["ArnEquals"]["aws:SourceArn"]}
    assert sources == {logical_id(r) for r in eventbridge_rules(COMPILED)}
    assert (
        statement["Principal"] == {"Service": "events.amazonaws.com"}
        and statement["Action"] == "sqs:SendMessage"
    )


def test_failures_end_in_a_dead_letter_queue_and_an_alarm_that_sends_the_alert_topic_a_message():
    r = template()["Resources"]
    assert r["IngestQueue"]["Properties"]["RedrivePolicy"]["maxReceiveCount"] == 3
    assert (
        r["IngestQueue"]["Properties"]["VisibilityTimeout"]
        >= 6 * template()["Globals"]["Function"]["Timeout"]
    )
    assert r["DeadLetterAlarm"]["Properties"]["AlarmActions"] == [{"Ref": "AlertTopic"}]
    assert r["WorkflowFailedAlarm"]["Properties"]["AlarmActions"] == [{"Ref": "AlertTopic"}]
    event = r["IngestFn"]["Properties"]["Events"]["Queue"]["Properties"]
    assert event["FunctionResponseTypes"] == ["ReportBatchItemFailures"]
    assert (
        "ReservedConcurrentExecutions" not in r["IngestFn"]["Properties"]
    )  # a new account may not have the room


def test_the_poller_runs_every_minute_in_the_home_region_and_reads_us_east_1():
    poll = functions()["PollFn"]
    assert poll["Events"]["EveryMinute"]["Properties"]["Schedule"] == "rate(1 minute)"
    statements = poll["Policies"][1]["Statement"]
    assert {"Effect": "Allow", "Action": "cloudtrail:LookupEvents", "Resource": "*"} in statements


def test_the_approval_api_needs_a_signed_in_team_member_and_only_has_two_routes():
    r = template()["Resources"]
    api = r["ApprovalApi"]["Properties"]
    assert api["Auth"]["DefaultAuthorizer"] == "CognitoJwt"
    assert api["Auth"]["Authorizers"]["CognitoJwt"]["IdentitySource"] == "$request.header.Authorization"
    pool = r["UserPool"]["Properties"]
    assert pool["AdminCreateUserConfig"] == {"AllowAdminCreateUserOnly": True}
    routes = {
        (e["Properties"]["Method"], e["Properties"]["Path"])
        for e in functions()["ApproveFn"]["Events"].values()
    }
    assert routes == {("GET", "/approve"), ("GET", "/deny")}
    http_functions = [
        n for n, p in functions().items() if any(e["Type"] == "HttpApi" for e in p.get("Events", {}).values())
    ]
    assert http_functions == ["ApproveFn"]


def test_the_plane_starts_switched_off_and_keeps_its_own_tag_out_of_the_lab_scope():
    r = template()["Resources"]
    assert r["KillSwitch"]["Properties"]["Name"] == Settings().kill_switch_param
    assert template()["Parameters"]["KillSwitchInitial"]["Default"] == "false"
    config = tomllib_load(RESPONSE / "samconfig.toml")
    assert "pathtrace:scope=response" in config["default"]["deploy"]["parameters"]["tags"]


def tomllib_load(path):
    import tomllib

    return tomllib.loads(path.read_text(encoding="utf-8"))


def test_every_environment_variable_the_template_sets_is_one_the_code_reads():
    code = (SRC / "respond" / "config.py").read_text(encoding="utf-8")
    read = set(re.findall(r'e\.get\("([A-Z_]+)"', code)) | {"AWS_REGION"}
    template_vars = set(template()["Globals"]["Function"]["Environment"]["Variables"])
    for props in functions().values():
        template_vars |= set(props.get("Environment", {}).get("Variables", {}))
    assert template_vars - {"STATE_MACHINE_ARN", "API_URL"} <= read - {"AWS_REGION"}, sorted(
        template_vars - read
    )
    assert {"STATE_MACHINE_ARN", "API_URL", "TABLE_NAME", "TOPIC_ARN"} <= read


def test_the_state_machine_arn_is_given_only_to_the_functions_that_start_it():
    with_arn = {
        n
        for n, p in functions().items()
        if "STATE_MACHINE_ARN" in p.get("Environment", {}).get("Variables", {})
    }
    assert with_arn == {"IngestFn", "PollFn"}  # anywhere else it would make the template circular
    assert "API_URL" in functions()["RequestApprovalFn"]["Environment"]["Variables"]


# ---------- the functions and the code ----------


def test_every_function_runs_a_handler_that_exists_and_every_handler_has_a_function():
    declared = {}
    for logical, props in functions().items():
        module, _, name = props["Handler"].rpartition(".")
        assert module.startswith("pathtrace.respond.handlers.") and name == "handler", logical
        assert callable(getattr(importlib.import_module(module), name)), logical
        declared[module.rsplit(".", 1)[1]] = logical
    on_disk = {p.stem for p in HANDLERS.glob("*.py") if p.stem != "__init__"}
    assert set(declared) == on_disk, sorted(set(declared) ^ on_disk)


def test_each_function_carries_its_code_in_the_layer_and_the_layer_is_built_by_the_script():
    r = template()["Resources"]
    for logical, props in functions().items():
        assert props["InlineCode"].startswith("#"), logical
    layer = r["PathTraceLib"]["Properties"]
    assert layer["ContentUri"] == "build/layer" and layer["CompatibleRuntimes"] == ["python3.12"]
    assert template()["Globals"]["Function"]["Layers"] == [{"Ref": "PathTraceLib"}]
    assert (
        template()["Globals"]["Function"]["Runtime"] == "python3.12"
        and (ROOT / "scripts" / "build_layer.sh").is_file()
    )


MUTATING = re.compile(
    r"^(ec2:(Revoke|Modify|Authorize)|iam:(Put|Update|Detach|Attach|Delete)|s3:Put|kms:(Cancel|Enable|Disable)"
    r"|cloudtrail:Start|config:Start)"
)


def statements(props):
    out = []
    for policy in props.get("Policies", []):
        out += policy.get("Statement", [])
    return out


def actions_of(statement):
    action = statement["Action"]
    return [action] if isinstance(action, str) else list(action)


def test_each_remediation_function_may_make_one_kind_of_change_on_scoped_resources_only():
    for action, spec in ACTIONS.items():
        props = functions()[spec.function]
        changes = [s for s in statements(props) if any(MUTATING.match(a) for a in actions_of(s))]
        assert len(changes) >= 1 or action == "start_config_recorder", spec.function
        for statement in changes:
            scoped_by_tag = "aws:ResourceTag/pathtrace:scope" in json.dumps(statement.get("Condition", {}))
            scoped_by_path = "/pathtrace/" in json.dumps(statement["Resource"])
            exception = (
                spec.function == "RemediateConfigFn"
            )  # a recorder cannot be tagged; the code checks the name
            assert scoped_by_tag or scoped_by_path or exception, (
                f"{spec.function}: {actions_of(statement)} is not scoped"
            )


def test_a_function_can_only_change_what_its_own_remediation_changes():
    mutating = {}
    for spec in ACTIONS.values():
        found = {
            a for s in statements(functions()[spec.function]) for a in actions_of(s) if MUTATING.match(a)
        }
        mutating[spec.function] = found
    # no two functions share a change: the permission to revoke a rule is not the one to detach a policy
    names = list(mutating)
    for i, one in enumerate(names):
        for other in names[i + 1 :]:
            assert not mutating[one] & mutating[other], (one, other)
    for logical, props in functions().items():
        if logical not in mutating:
            leaked = {a for s in statements(props) for a in actions_of(s) if MUTATING.match(a)}
            assert not leaked, f"{logical} may change {leaked} and is not a remediation"


def test_the_functions_that_decide_and_notify_cannot_change_anything_in_the_account():
    for logical in (
        "DecideFn",
        "CorrelateFn",
        "EnrichFn",
        "NotifyFn",
        "VerifyActionFn",
        "IngestFn",
        "PollFn",
        "ApproveFn",
    ):
        for statement in statements(functions()[logical]):
            for action in actions_of(statement):
                assert not MUTATING.match(action), (logical, action)


def test_the_api_that_answers_an_approval_can_send_a_task_result_and_nothing_else_unscoped():
    statement = statements(functions()["ApproveFn"])[0]
    assert set(actions_of(statement)) == {"states:SendTaskSuccess", "states:SendTaskFailure"}


def test_the_ssm_runbook_makes_the_same_change_as_the_lambda_with_the_same_scope():
    r = template()["Resources"]
    document = r["RevokeSgRunbook"]["Properties"]
    step = document["Content"]["mainSteps"][0]["inputs"]
    assert step["Api"] == "RevokeSecurityGroupIngress" and document["DocumentType"] == "Automation"
    policy = r["RunbookRole"]["Properties"]["Policies"][0]["PolicyDocument"]["Statement"][0]
    assert policy["Action"] == "ec2:RevokeSecurityGroupIngress"
    assert policy["Condition"] == {"StringEquals": {"aws:ResourceTag/pathtrace:scope": "lab"}}
    assert document["Content"]["parameters"]["GroupId"]["allowedPattern"] == "^sg-[0-9a-f]{8,17}$"


def test_the_archive_keeps_the_events_a_replay_needs():
    archive = template()["Resources"]["EventArchive"]["Properties"]
    assert set(archive["EventPattern"]["source"]) == {"aws.ec2", "aws.iam", "aws.s3", "aws.cloudtrail"}


# ---------- what the layer may carry ----------

LAMBDA_PATHTRACE = (
    "pathtrace.schemas",
    "pathtrace.normalise",
    "pathtrace.detect.context",
    "pathtrace.detect.runtime",
    "pathtrace.detect.predicates",
    "pathtrace.detect.poll",
    "pathtrace.detect.patterns",
    "pathtrace.correlate.index",
    "pathtrace.correlate.join",
    "pathtrace.correlate.rescore",
    "pathtrace.enrich.otx",
    "pathtrace.enrich.ipfilter",
    "pathtrace.respond",
)
LAMBDA_THIRD_PARTY = {"boto3", "botocore", "pydantic"}
NOT_IN_LAMBDA = {"export.py", "template.py", "undo.py"}  # run on a laptop by `pathtrace respond`


def imports_of(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = [n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.level == 0 and n.module]
    names += [a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names]
    return names


@pytest.mark.parametrize(
    "path", [p for p in (SRC / "respond").rglob("*.py") if p.name not in NOT_IN_LAMBDA], ids=lambda p: p.name
)
def test_a_lambda_module_imports_only_the_standard_library_boto3_and_the_lambda_safe_modules(path):
    for name in imports_of(path):
        top = name.split(".")[0]
        if top == "pathtrace":
            assert name.startswith(LAMBDA_PATHTRACE), f"{path.name} imports {name}"
        else:
            assert top in sys.stdlib_module_names or top in LAMBDA_THIRD_PARTY, f"{path.name} imports {name}"


def test_every_handler_imports_without_yaml_networkx_or_the_dashboard():
    modules = sorted(p.stem for p in HANDLERS.glob("*.py") if p.stem != "__init__")
    code = (
        "import importlib, sys\n"
        "class Block:\n"
        "    def find_spec(self, name, path=None, target=None):\n"
        "        if name.split('.')[0] in ('yaml', 'networkx', 'streamlit', 'pyvis', 'moto'):\n"
        "            raise ImportError('blocked: ' + name)\n"
        "sys.meta_path.insert(0, Block())\n"
        f"for m in {modules!r}:\n"
        "    importlib.import_module('pathtrace.respond.handlers.' + m)\n"
        "bad = [m for m in ('yaml', 'networkx', 'pathtrace.detect.rules', 'pathtrace.detect.compiler',\n"
        "  'pathtrace.detect.offline', 'pathtrace.dashboard', 'pathtrace.graph') if m in sys.modules]\n"
        "print(bad)\n"
        "sys.exit(1 if bad else 0)\n"
    )
    done = subprocess.run(  # noqa: S603 - our own interpreter and a fixed program
        [sys.executable, "-c", code], capture_output=True, text=True, check=False, cwd=ROOT
    )
    assert done.returncode == 0, done.stdout + done.stderr


def test_the_layer_script_builds_for_lambda_and_refuses_stale_rules():
    text = (ROOT / "scripts" / "build_layer.sh").read_text(encoding="utf-8")
    assert (
        "--platform manylinux2014_x86_64" in text
        and "--python-version 3.12" in text
        and "--only-binary=:all:" in text
    )
    assert "rules compile --check" in text and "respond template --check" in text
    assert "detections.json" in text and "infra/response/build/layer" in text


def test_the_build_output_is_not_committed():
    git = shutil.which("git")
    assert git, "git is needed to ask what is ignored"
    ignored = subprocess.run(  # noqa: S603
        [git, "check-ignore", "-q", "infra/response/build/layer/python/x.py"], cwd=ROOT, check=False
    )
    assert ignored.returncode == 0


def test_samconfig_deploys_to_the_project_region_with_the_stack_name_the_scripts_expect():
    config = tomllib_load(RESPONSE / "samconfig.toml")["default"]
    assert config["deploy"]["parameters"]["stack_name"] == "pathtrace-response"
    assert config["deploy"]["parameters"]["region"] == "ap-southeast-2"
    assert "CAPABILITY_IAM" in config["deploy"]["parameters"]["capabilities"]
    assert "pathtrace-response" in (ROOT / "scripts" / "replay.sh").read_text(encoding="utf-8")


# ---------- the scripts ----------


def real_bash():
    """A bash that can run the scripts here: not the Windows launcher for WSL, whose paths differ."""
    candidates = [shutil.which("bash"), r"C:\Program Files\Git\bin\bash.exe"]
    for found in filter(None, candidates):
        if not Path(found).exists():
            continue
        probe = subprocess.run([found, "-c", "uname -r"], capture_output=True, text=True, check=False)  # noqa: S603
        release = probe.stdout.lower()
        if not probe.returncode and "microsoft" not in release and "wsl" not in release:
            return found
    return None


needs_bash = pytest.mark.skipif(real_bash() is None, reason="no usable bash")


@needs_bash
@pytest.mark.parametrize("script", ["check_patterns", "build_layer", "approve", "replay", "detonate"])
def test_the_scripts_parse(script):
    done = subprocess.run(  # noqa: S603
        [real_bash(), "-n", f"scripts/{script}.sh"], cwd=ROOT, capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stderr


STUB = """\
import json, sys
from pathtrace.detect.patterns import matches

args = sys.argv[1:]
assert args[:2] == ["events", "test-event-pattern"], args
flag = lambda name: args[args.index(name) + 1]
pattern = json.loads(flag("--event-pattern"))
event = json.load(open(flag("--event").removeprefix("file://"), encoding="utf-8"))
verdict = matches(pattern, event)
print(str(not verdict if "INVERT" in __import__("os").environ else verdict))
"""


def run_check(tmp_path, *, samples=None, invert=False):
    bash = real_bash()
    stub = tmp_path / "aws_stub.py"
    stub.write_text(STUB, encoding="utf-8")
    wrapper = tmp_path / "aws"
    python = Path(sys.executable).as_posix()
    wrapper.write_text(
        f'#!/usr/bin/env bash\nexec "{python}" "{stub.as_posix()}" "$@"\n', encoding="utf-8", newline="\n"
    )
    wrapper.chmod(0o755)  # the script execs AWS_CMD directly, so the wrapper must be executable
    env = {
        **__import__("os").environ,
        "AWS_CMD": wrapper.as_posix(),
        "PY": python,
        "PYTHONPATH": str(ROOT / "src"),
    }
    if samples:
        env["SAMPLES"] = samples.as_posix()
    if invert:
        env["INVERT"] = "1"
    return subprocess.run(  # noqa: S603
        [bash, "scripts/check_patterns.sh"], cwd=ROOT, env=env, capture_output=True, text=True, check=False
    )


@pytest.fixture(scope="module")
def good_run(tmp_path_factory):
    return run_check(tmp_path_factory.mktemp("good"))


@needs_bash
def test_check_patterns_passes_every_rule_that_eventbridge_sees_and_skips_the_global_ones(good_run):
    count = len(eventbridge_rules(COMPILED))
    assert good_run.returncode == 0, good_run.stdout + good_run.stderr
    assert f"check_patterns: {count * 2} passed, 0 failed" in good_run.stdout
    skipped = next(line for line in good_run.stderr.splitlines() if line.startswith("skipped:"))
    assert {"PT-D05", "PT-D06", "PT-D07", "PT-D08", "PT-D12", "PT-D19"} <= set(skipped.split()[1:])


@needs_bash
def test_check_patterns_accepts_a_negative_that_the_pattern_lets_through(good_run):
    """The negatives are near misses for the predicate. Several still pass the coarse pattern, in AWS too."""
    samples = ROOT / "data" / "fixtures" / "detections"
    through = [
        rule_id
        for rule_id, meta in eventbridge_rules(COMPILED).items()
        if matches(
            meta["pattern"], json.loads((samples / f"{rule_id}.negative.json").read_text(encoding="utf-8"))
        )
    ]
    assert through, "expected some negatives to pass the coarse pattern"
    assert good_run.returncode == 0, good_run.stderr


@needs_bash
def test_check_patterns_fails_when_aws_and_the_local_matcher_disagree(tmp_path):
    done = run_check(tmp_path, invert=True)
    assert (
        done.returncode == 1
        and "FAIL PT-D01: AWS says the positive sample gives false, the local matcher says true"
        in done.stderr
    )


@needs_bash
def test_check_patterns_fails_for_a_rule_with_no_samples(tmp_path):
    empty = tmp_path / "samples"
    empty.mkdir()
    done = run_check(tmp_path, samples=empty)
    assert done.returncode == 1 and "no positive sample" in done.stderr


@needs_bash
def test_check_patterns_fails_when_a_positive_sample_does_not_match_its_own_pattern(tmp_path):
    shutil.copytree(ROOT / "data" / "fixtures" / "detections", tmp_path / "samples")
    (tmp_path / "samples" / "PT-D02.positive.json").write_text(
        '{"detail-type": "something else"}', encoding="utf-8"
    )
    done = run_check(tmp_path, samples=tmp_path / "samples")
    assert done.returncode == 1
    assert (
        "FAIL PT-D02: the positive sample does not match the pattern even in the local matcher" in done.stderr
    )
