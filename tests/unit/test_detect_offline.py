"""The offline engine (windows, skipped rules), the Lambda-side runtime and the Lambda layer limits."""

import ast
import sys
from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest

from pathtrace.detect import compiler
from pathtrace.detect.context import Context
from pathtrace.detect.offline import OfflineEngine
from pathtrace.detect.rules import load_rules
from pathtrace.detect.runtime import evaluate, load_compiled
from pathtrace.normalise import to_event, to_events
from pathtrace.schemas import Severity
from tests.unit.detect_cases import (
    APP_ROLE,
    CONTEXT,
    SENSITIVE,
    T0,
    burst,
    cases,
    envelope,
    record,
    role_session,
    user,
)

ROOT = Path(__file__).resolve().parents[2]
RULES = load_rules()
S3 = "s3.amazonaws.com"


def reads(who, count, step, *, name="r", start=0, bucket=SENSITIVE):
    def make(n, at):
        return record(
            n,
            S3,
            "GetObject",
            identity=who,
            at=at + timedelta(seconds=start),
            request={"bucketName": bucket, "key": "k"},
            read_only=True,
        )

    return to_events(burst(name, count, step, make))


def lists(who, count, step, *, name="l"):
    def make(n, at):
        return record(n, "iam.amazonaws.com", "ListRoles", identity=who, at=at, read_only=True)

    return to_events(burst(name, count, step, make))


def run(events, ctx=CONTEXT, **kw):
    return OfflineEngine(RULES, ctx, **kw).run(events)


# ---------- windows ----------


def test_a_burst_of_reads_by_an_unusual_principal_raises_one_alert():
    detection = run(reads(role_session("batch-role"), 60, 2))
    ours = detection.by_rule()["PT-D19"]
    assert len(ours) == 2  # 60 reads at a threshold of 25: one alert per burst, not one per read
    assert all(len(a.event_ids) == 25 for a in ours)


def test_fewer_reads_than_the_threshold_raise_nothing():
    assert "PT-D19" not in run(reads(role_session("batch-role"), 24, 2)).by_rule()


def test_reads_spread_beyond_the_window_do_not_add_up():
    assert (
        "PT-D19" not in run(reads(role_session("batch-role"), 40, 20)).by_rule()
    )  # 20 s apart: 15 per 5 min


def test_a_baseline_principal_may_read_in_bulk():
    assert "PT-D19" not in run(reads(role_session("app-role"), 60, 2)).by_rule()


def test_each_principal_is_counted_on_its_own():
    one = reads(role_session("batch-role", "a"), 15, 2, name="a")
    two = reads(role_session("other-role", "b"), 15, 2, name="b")
    assert "PT-D19" not in run(one + two).by_rule()


def test_sessions_of_one_role_count_together():
    first = reads(role_session("batch-role", "s1"), 15, 2, name="a")
    second = reads(role_session("batch-role", "s2"), 15, 2, name="b", start=1)
    assert "PT-D19" in run(first + second).by_rule()


def test_reads_of_another_bucket_are_not_counted():
    assert "PT-D19" not in run(reads(role_session("batch-role"), 60, 2, bucket="not-sensitive")).by_rule()


def test_recon_counts_listings_but_skips_broad_readers():
    scanner = role_session("pt-reader")
    ctx = replace(CONTEXT, broad_readers=frozenset({scanner["sessionContext"]["sessionIssuer"]["arn"]}))
    assert "PT-D12" in run(lists(user("recon-user"), 25, 2), ctx).by_rule()
    assert (
        "PT-D12" in run(lists(scanner, 25, 2)).by_rule()
    )  # not listed as a broad reader in the sample context
    assert "PT-D12" not in run(lists(scanner, 25, 2), ctx).by_rule()
    assert "PT-D12" not in run(lists(user("recon-user"), 10, 2)).by_rule()


def test_an_alert_names_the_events_in_the_burst():
    detection = run(lists(user("recon-user"), 20, 2))
    (alert,) = detection.by_rule()["PT-D12"]
    assert len(alert.event_ids) == 20
    assert alert.attack_technique == "T1580"
    assert alert.severity is Severity.MEDIUM
    assert alert.time == T0


def test_events_are_sorted_before_a_window_is_counted():
    events = lists(user("recon-user"), 25, 2)
    assert "PT-D12" in run(list(reversed(events))).by_rule()


# ---------- missing context ----------


def test_a_rule_whose_context_is_missing_is_skipped_and_reported_not_treated_as_no_match():
    detection = run(reads(role_session("batch-role"), 60, 2), ctx=Context(account_id="111122223333"))
    skipped = {s.rule_id: s.reason for s in detection.skipped}
    assert {"PT-D10", "PT-D11", "PT-D12", "PT-D13", "PT-D16", "PT-D19"} <= set(skipped)
    assert "sensitive_buckets" in skipped["PT-D19"]
    assert "PT-D19" not in detection.by_rule()


def test_rules_that_need_nothing_still_run_without_context():
    detection = OfflineEngine(RULES).run(to_events(cases()["PT-D03"]["positive"]))
    assert [a.rule_id for a in detection.alerts] == ["PT-D03"]
    assert "PT-D03" not in {s.rule_id for s in detection.skipped}


def test_an_empty_set_is_known_and_none_is_unknown():
    unknown = Context()
    empty = Context(secret_readers=frozenset())
    assert unknown.missing(("secret_readers",)) == ("secret_readers",)
    assert empty.missing(("secret_readers",)) == ()


# ---------- context files ----------


def test_context_round_trips_through_a_dict():
    assert Context.from_dict(CONTEXT.to_dict()) == CONTEXT
    assert Context.from_dict(Context().to_dict()) == Context()


def test_context_ignores_nothing_silently():
    with pytest.raises((ValueError, TypeError, KeyError)):
        Context.from_dict({"privileged_roles": "not a list", "surprise": 1})


# ---------- the Lambda-side runtime ----------


@pytest.fixture(scope="module")
def compiled():
    return load_compiled(ROOT / "infra" / "response" / "detections.json")


def test_the_runtime_reads_the_compiled_file_and_fires_the_right_rule(compiled):
    event = to_event(cases()["PT-D01"]["positive"])
    result = evaluate(event, compiled, CONTEXT)
    assert [a.rule_id for a in result.alerts] == ["PT-D01"]
    assert result.alerts[0].attack_technique == "T1685.002"


def test_the_runtime_agrees_with_the_offline_engine_on_every_single_event_sample(compiled):
    for rule_id, case in cases().items():
        if rule_id in {"PT-D12", "PT-D19"}:
            continue
        for kind in ("positive", "negative"):
            event = to_event(case[kind])
            alerts = {a.rule_id for a in evaluate(event, compiled, CONTEXT).alerts}
            assert (rule_id in alerts) == (kind == "positive"), (rule_id, kind)


def test_the_runtime_does_not_run_windowed_rules(compiled):
    event = to_event(
        envelope(
            record(
                "g", S3, "GetObject", identity=role_session("batch-role"), request={"bucketName": SENSITIVE}
            )
        )
    )
    assert not evaluate(event, compiled, CONTEXT).alerts


def test_the_runtime_reports_what_it_could_not_run(compiled):
    event = to_event(cases()["PT-D01"]["positive"])
    result = evaluate(event, compiled, Context())
    assert "PT-D10" in {s.rule_id for s in result.skipped}
    assert [a.rule_id for a in result.alerts] == ["PT-D01"]


def test_the_runtime_can_be_asked_for_the_offline_rules(compiled):
    event = to_event(cases()["PT-D01"]["positive"])
    assert evaluate(event, compiled, CONTEXT, runs_in="offline").alerts


def test_the_runtime_accepts_parsed_data_and_refuses_an_unknown_version(compiled):
    assert load_compiled(dict(compiled)) == compiled
    with pytest.raises(ValueError, match="version"):
        load_compiled({"version": 99, "rules": {}})


def test_a_compiled_file_that_names_an_unknown_predicate_fails_loudly(compiled):
    broken = {
        "version": 1,
        "rules": {"PT-D99": {**compiled["rules"]["PT-D01"], "predicate": "no_such_thing"}},
    }
    with pytest.raises(KeyError, match="no_such_thing"):
        evaluate(to_event(cases()["PT-D01"]["positive"]), broken, CONTEXT)


def test_the_compiled_rules_equal_what_the_rule_files_compile_to(compiled):
    assert dict(compiled) == compiler.compile_rules(RULES)


# ---------- Lambda-safe imports ----------

LAMBDA_SAFE = ("predicates.py", "context.py", "runtime.py")
ALLOWED_PATHTRACE = ("pathtrace.schemas", "pathtrace.detect.context", "pathtrace.detect.predicates")


def imports_of(path: Path) -> list[str]:
    names: list[str] = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.append(node.module)
    return names


@pytest.mark.parametrize("filename", LAMBDA_SAFE)
def test_lambda_safe_modules_import_only_the_standard_library_and_the_shared_schemas(filename):
    """build-split.md: Lambda-safe modules use only the standard library. pydantic comes with the schemas."""
    for name in imports_of(ROOT / "src" / "pathtrace" / "detect" / filename):
        top = name.split(".")[0]
        assert top in sys.stdlib_module_names or top in {"pydantic", "pydantic_core", "pathtrace"}, name
        if top == "pathtrace":
            assert name.startswith(ALLOWED_PATHTRACE), f"{filename} imports {name}"


def test_importing_the_lambda_modules_does_not_load_yaml_or_the_rule_loader():
    import subprocess

    code = (
        "import sys, pathtrace.detect.runtime, pathtrace.detect.predicates, pathtrace.detect.context;"
        "bad = [m for m in ('yaml', 'pathtrace.detect.rules', 'pathtrace.detect.compiler',"
        " 'pathtrace.detect.offline', 'pathtrace.detect.patterns') if m in sys.modules];"
        "print(bad); sys.exit(1 if bad else 0)"
    )
    done = subprocess.run(  # noqa: S603 - our own interpreter and a fixed program
        [sys.executable, "-c", code], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stdout + done.stderr


def test_the_engine_never_reads_the_planted_tag():
    """Only graph/labels.py may know which resources the lab planted. A rule that read it would cheat."""
    for path in (ROOT / "src" / "pathtrace" / "detect").glob("*.py"):
        assert "pathtrace:planted" not in path.read_text(encoding="utf-8"), path.name


def test_the_app_role_in_the_sample_context_is_the_baseline_and_the_secret_reader():
    assert APP_ROLE in CONTEXT.baseline_principals and APP_ROLE in CONTEXT.secret_readers
