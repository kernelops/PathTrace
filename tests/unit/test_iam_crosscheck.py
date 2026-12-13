"""The M3 cross-check: probe generation, the file formats, the comparison and the simulator runner."""

import json
import pathlib

import pytest

from pathtrace.iam_eval import IamEvaluator
from pathtrace.iam_eval.crosscheck import (
    TARGET,
    SimulatorResult,
    compare,
    read_results,
    write_results,
)
from pathtrace.iam_eval.probes import Probe, generate_probes, read_probes, resource_kind, write_probes
from pathtrace.iam_eval.simulator import PLACEHOLDER_ACCOUNT, context_entries, run_probes, simulate_probe
from pathtrace.normalise import load_snapshot
from pathtrace.schemas import Decision
from tests.unit.iam_helpers import account, allow, arn_role, arn_user, bucket, deny, doc, role, stmt, user

HANDMADE = pathlib.Path(__file__).resolve().parents[2] / "data" / "fixtures" / "handmade"
LABEL = {
    Decision.ALLOW: "allowed",
    Decision.EXPLICIT_DENY: "explicitDeny",
    Decision.IMPLICIT_DENY: "implicitDeny",
}


def snapshot(name: str):
    return load_snapshot(HANDMADE / f"{name}.json")


def perfect_results(probes, evaluator, context=None):
    """What a simulator that always agreed with the evaluator would say."""
    out = []
    for p in probes:
        verdict = evaluator.explain(
            p.principal, p.action, p.resource, context, use_resource_policy=p.resource_policy is not None
        )
        decision = (
            verdict.decision if verdict.decision is not Decision.CONDITIONAL else Decision.IMPLICIT_DENY
        )
        out.append(SimulatorResult(p.id, LABEL[decision]))
    return out


# ---------- probe generation ----------


@pytest.mark.parametrize("name", ["p1", "p6"])
def test_generates_300_probes_from_a_small_snapshot(name):
    probes = generate_probes(snapshot(name), count=300)
    assert len(probes) == 300
    assert len({(p.principal, p.action, p.resource) for p in probes}) == 300  # no repeats
    assert len({p.id for p in probes}) == 300


def test_a_snapshot_without_principals_gives_no_probes():
    assert generate_probes(snapshot("d1")) == []


def test_generation_is_repeatable_and_the_seed_matters():
    snap = snapshot("p6")
    assert generate_probes(snap, 100, seed=1) == generate_probes(snap, 100, seed=1)
    assert generate_probes(snap, 100, seed=1) != generate_probes(snap, 100, seed=2)


def test_probes_are_spread_across_principals():
    probes = generate_probes(snapshot("p6"), count=60)
    assert {p.principal for p in probes} == {
        "arn:aws:iam::111122223333:user/pathtrace/dev-priya",
        "arn:aws:iam::111122223333:role/pathtrace/dev-fn-role",
    }


def test_probes_ask_sensible_questions():
    probes = generate_probes(snapshot("p6"), count=300)
    asked = {(p.action, p.resource) for p in probes}
    assert ("iam:PassRole", "arn:aws:iam::111122223333:role/pathtrace/dev-fn-role") in asked
    assert ("lambda:CreateFunction", "*") in asked
    assert ("s3:GetObject", "arn:aws:s3:::pt-customer-data-suffix/probe-object.txt") in asked


def test_a_policy_action_is_asked_about_resources_of_its_service():
    services = account(users=[user("amy", inline={"p": doc(allow("dynamodb:BatchGetItem", "*"))})])
    services["dynamodb"] = {
        "tables": [{"TableArn": "arn:aws:dynamodb:us-east-1:111122223333:table/t", "TableName": "t"}]
    }
    asked = {(p.action, p.resource) for p in generate_probes(services, 300)}
    assert ("dynamodb:BatchGetItem", "arn:aws:dynamodb:us-east-1:111122223333:table/t") in asked


def test_resource_policies_go_with_user_probes_and_are_left_out_for_roles():
    policy = doc(stmt("Allow", "s3:GetObject", "arn:aws:s3:::data/*", principal="*"))
    services = account(users=[user("amy")], roles=[role("r")], buckets=[bucket("data", policy=policy)])
    probes = [p for p in generate_probes(services, 500) if p.resource.startswith("arn:aws:s3:::data")]
    for p in probes:
        if p.principal == arn_user("amy"):
            assert p.resource_policy == policy and not p.resource_policy_omitted
        else:
            assert p.principal == arn_role("r")
            assert p.resource_policy is None and p.resource_policy_omitted


@pytest.mark.parametrize(
    ("arn", "kind"),
    [
        ("*", "any"),
        ("arn:aws:s3:::b", "bucket"),
        ("arn:aws:s3:::b/k", "object"),
        ("arn:aws:iam::1:role/x", "role"),
        ("arn:aws:iam::1:user/x", "user"),
        ("arn:aws:iam::1:policy/x", "policy"),
        ("arn:aws:kms:us-east-1:1:key/k", "key"),
        ("arn:aws:lambda:us-east-1:1:function:f", "function"),
        ("arn:aws:dynamodb:us-east-1:1:table/t", "table"),
        ("arn:aws:sqs:us-east-1:1:q", "queue"),
        ("arn:aws:sns:us-east-1:1:t", "topic"),
        ("arn:aws:secretsmanager:us-east-1:1:secret:s-AbC", "secret"),
        ("arn:aws:ec2:us-east-1:1:instance/i-1", "instance"),
        ("arn:aws:ec2:us-east-1:1:security-group/sg-1", "security-group"),
        ("nonsense", "any"),
    ],
)
def test_resource_kind(arn, kind):
    assert resource_kind(arn) == kind


# ---------- file formats ----------


def test_probe_file_round_trips(tmp_path):
    probes = generate_probes(snapshot("p6"), count=50)
    path = tmp_path / "probes.json"
    write_probes(path, probes)
    again, context = read_probes(path)
    assert again == probes
    assert context["aws:SecureTransport"] is True  # the context the evaluator assumes travels with the probes


def test_probe_file_rejects_a_wrong_version_and_duplicate_ids(tmp_path):
    path = tmp_path / "probes.json"
    path.write_text(json.dumps({"version": 99, "probes": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="version"):
        read_probes(path)
    same = {"id": "p1", "principal": "a", "action": "b", "resource": "c"}
    path.write_text(json.dumps({"version": 1, "probes": [same, same]}), encoding="utf-8")
    with pytest.raises(ValueError, match="unique"):
        read_probes(path)


def test_results_file_round_trips(tmp_path):
    results = [
        SimulatorResult("p1", "allowed"),
        SimulatorResult("p2", "implicitDeny", ("aws:SourceIp",)),
        SimulatorResult("p3", "", error="AccessDenied"),
    ]
    path = tmp_path / "results.json"
    write_results(path, results)
    assert read_results(path) == results


# ---------- the comparison ----------


def test_perfect_agreement_scores_100_percent():
    snap = snapshot("p6")
    evaluator = IamEvaluator(snap)
    probes = generate_probes(snap, 300)
    check = compare(probes, perfect_results(probes, evaluator), evaluator)
    assert check.agreement == 1.0
    assert check.meets_target()
    assert check.disagree == 0
    assert check.agree + check.conditional == 300


def test_a_wrong_simulator_answer_is_a_disagreement_and_lowers_the_score():
    snap = snapshot("p6")
    evaluator = IamEvaluator(snap)
    probes = generate_probes(snap, 100)
    results = perfect_results(probes, evaluator)
    flipped = next(i for i, r in enumerate(results) if r.decision == "allowed")
    results[flipped] = SimulatorResult(results[flipped].id, "implicitDeny")
    check = compare(probes, results, evaluator)
    assert check.disagree == 1
    assert check.agreement == (check.comparable - 1) / check.comparable
    [row] = check.disagreements
    assert row.evaluator is Decision.ALLOW and row.simulator == "implicitDeny"
    assert row.cause == "evaluator_bug"  # no known reason, so it is treated as ours to fix


def test_explicit_and_implicit_deny_are_different_answers_for_m3_but_the_same_for_allow_versus_deny():
    services = account(users=[user("amy", inline={"p": doc(deny("s3:GetObject"))})])
    evaluator = IamEvaluator(services)
    probe = Probe("p1", arn_user("amy"), "s3:GetObject", "arn:aws:s3:::b/k")
    check = compare([probe], [SimulatorResult("p1", "implicitDeny")], evaluator)
    assert check.agreement == 0.0
    assert check.agreement_on_allow_vs_deny == 1.0


def test_conditional_answers_are_counted_but_not_scored():
    services = account(
        users=[
            user(
                "amy",
                inline={
                    "p": doc(
                        stmt(
                            "Allow",
                            "s3:*",
                            "*",
                            condition={"StringEquals": {"aws:RequestedRegion": "us-east-1"}},
                        )
                    )
                },
            )
        ]
    )
    probe = Probe("p1", arn_user("amy"), "s3:GetObject", "arn:aws:s3:::b/k")
    check = compare([probe], [SimulatorResult("p1", "implicitDeny")], IamEvaluator(services))
    assert (check.conditional, check.comparable, check.agreement) == (1, 0, None)
    assert "no probe could be compared" in check.summary()


def test_probes_without_a_result_or_with_an_error_are_not_run():
    evaluator = IamEvaluator(account(users=[user("amy")]))
    probes = [
        Probe("p1", arn_user("amy"), "s3:GetObject", "*"),
        Probe("p2", arn_user("amy"), "s3:GetObject", "*"),
    ]
    check = compare(probes, [SimulatorResult("p2", "", error="AccessDenied")], evaluator)
    assert check.not_run == 2
    assert check.agreement is None


# ---------- classifying disagreements ----------


def classify_one(services, probe, sim):
    [row] = compare([probe], [sim], IamEvaluator(services)).disagreements
    return row


def test_a_kms_disagreement_is_a_simulator_limit():
    """The simulator unions identity and key policy; KMS requires the key policy to grant access."""
    key = "arn:aws:kms:us-east-1:111122223333:key/k1"
    key_policy = doc(stmt("Allow", "kms:*", "*", principal={"AWS": arn_role("other")}))
    services = account(users=[user("amy", inline={"p": doc(allow("kms:*"))})])
    services["kms"]["keys"] = [{"KeyId": "k1", "Arn": key, "Policy": key_policy}]
    probe = Probe("p1", arn_user("amy"), "kms:Decrypt", key, resource_policy=key_policy)
    row = classify_one(services, probe, SimulatorResult("p1", "allowed"))
    assert row.evaluator is Decision.IMPLICIT_DENY
    assert row.cause == "simulator_limit" and "KMS" in row.note


def test_without_a_resource_policy_the_comparison_is_identity_only():
    """A role probe leaves the key policy out, so both engines answer from the role's own policy."""
    key = "arn:aws:kms:us-east-1:111122223333:key/k1"
    services = account(roles=[role("r", inline={"p": doc(allow("kms:*"))})])
    services["kms"]["keys"] = [
        {
            "KeyId": "k1",
            "Arn": key,
            "Policy": doc(stmt("Allow", "kms:*", "*", principal={"AWS": arn_role("other")})),
        }
    ]
    check = compare(
        [Probe("p1", arn_role("r"), "kms:Decrypt", key, None, True)],
        [SimulatorResult("p1", "allowed")],
        IamEvaluator(services),
    )
    assert check.agreement == 1.0


def test_missing_context_values_make_it_a_simulator_limit():
    services = account(users=[user("amy")])
    row = classify_one(
        services,
        Probe("p1", arn_user("amy"), "s3:GetObject", "*"),
        SimulatorResult("p1", "allowed", ("aws:SourceIp",)),
    )
    assert row.cause == "simulator_limit"


def test_an_unresolved_feature_is_an_unsupported_feature():
    """One condition fails for certain and another uses an operator the evaluator does not model."""
    condition = {
        "StringEquals": {"aws:username": "someone-else"},
        "NumericLessThan": {"aws:MultiFactorAuthAge": "3600"},
    }
    services = account(
        users=[user("amy", inline={"p": doc(stmt("Allow", "s3:*", "*", condition=condition))})]
    )
    row = classify_one(
        services, Probe("p1", arn_user("amy"), "s3:GetObject", "*"), SimulatorResult("p1", "allowed")
    )
    assert row.evaluator is Decision.IMPLICIT_DENY
    assert row.cause == "unsupported_feature"
    assert "NumericLessThan" in row.note


def test_a_manual_override_replaces_the_rule():
    services = account(users=[user("amy")])
    probe, sim = Probe("p1", arn_user("amy"), "s3:GetObject", "*"), SimulatorResult("p1", "allowed")
    check = compare(
        [probe], [sim], IamEvaluator(services), overrides={"p1": ("simulator_limit", "reviewed by hand")}
    )
    assert check.disagreements[0].cause == "simulator_limit"
    assert check.by_cause() == {"evaluator_bug": 0, "unsupported_feature": 0, "simulator_limit": 1}
    assert check.agreement == 0.0


def test_summary_reports_the_target_and_the_causes():
    services = account(users=[user("amy", inline={"p": doc(allow("s3:Get*"))})])
    evaluator = IamEvaluator(services)
    probes = [Probe(f"p{i}", arn_user("amy"), "s3:GetObject", "*") for i in range(1, 21)]
    results = [SimulatorResult(p.id, "allowed") for p in probes]
    results[0] = SimulatorResult("p1", "implicitDeny")
    check = compare(probes, results, evaluator)
    text = check.summary()
    assert "19/20 = 95.0%" in text and f"meets the {TARGET:.0%} target" in text
    assert "1 disagreements: evaluator_bug 1" in text
    results[1] = SimulatorResult("p2", "implicitDeny")
    assert "below" in compare(probes, results, evaluator).summary()


def test_the_disagreement_csv(tmp_path):
    services = account(users=[user("amy")])
    probe = Probe("p1", arn_user("amy"), "s3:GetObject", "*")
    check = compare([probe], [SimulatorResult("p1", "allowed")], IamEvaluator(services))
    path = tmp_path / "m3.csv"
    check.write_csv(path)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert lines[0].startswith("id,principal,action,resource,evaluator,simulator,cause,note")
    assert lines[1].startswith("p1,")
    assert "implicit_deny,allowed,evaluator_bug" in lines[1]


# ---------- the simulator runner (no AWS: a stand-in client) ----------


class FakeIam:
    def __init__(self, decision="allowed", missing=(), fail=None):
        self.calls, self.decision, self.missing, self.fail = [], decision, missing, fail

    def simulate_principal_policy(self, **kwargs):
        self.calls.append(kwargs)
        if self.fail:
            raise self.fail
        return {
            "EvaluationResults": [{"EvalDecision": self.decision, "MissingContextValues": list(self.missing)}]
        }


def test_context_entries_use_the_right_types_and_skip_absent_keys():
    entries = {
        e["ContextKeyName"]: e
        for e in context_entries(
            {
                "aws:SecureTransport": True,
                "aws:SourceIp": "203.0.113.5",
                "aws:RequestedRegion": "us-east-1",
                "aws:SourceVpce": None,
                "aws:TagKeys": ["a", "b"],
            }
        )
    }
    assert entries["aws:SecureTransport"] == {
        "ContextKeyName": "aws:SecureTransport",
        "ContextKeyType": "boolean",
        "ContextKeyValues": ["true"],
    }
    assert entries["aws:SourceIp"]["ContextKeyType"] == "ip"
    assert entries["aws:RequestedRegion"]["ContextKeyType"] == "string"
    assert entries["aws:TagKeys"]["ContextKeyType"] == "stringList"
    assert "aws:SourceVpce" not in entries


def test_the_runner_swaps_in_the_real_account_for_the_call_only():
    policy = doc(
        stmt(
            "Allow",
            "s3:GetObject",
            "arn:aws:s3:::data/*",
            principal={"AWS": f"arn:aws:iam::{PLACEHOLDER_ACCOUNT}:user/amy"},
        )
    )
    probe = Probe("p1", arn_user("amy"), "s3:GetObject", "arn:aws:s3:::data/k", resource_policy=policy)
    client = FakeIam()
    result = simulate_probe(client, probe, {"aws:SecureTransport": True}, real_account="555566667777")
    [call] = client.calls
    assert call["PolicySourceArn"] == "arn:aws:iam::555566667777:user/amy"
    assert "555566667777" in call["ResourcePolicy"] and PLACEHOLDER_ACCOUNT not in call["ResourcePolicy"]
    assert call["ActionNames"] == ["s3:GetObject"]
    assert result == SimulatorResult("p1", "allowed")
    assert "555566667777" not in json.dumps(result.__dict__)  # the real account never reaches the results


def test_a_role_probe_sends_no_resource_policy():
    client = FakeIam()
    simulate_probe(client, Probe("p1", arn_role("r"), "s3:GetObject", "*", None, True), {}, "555566667777")
    assert "ResourcePolicy" not in client.calls[0]


def test_the_runner_records_missing_context_and_errors_without_leaking_text():
    probe = Probe("p1", arn_user("amy"), "s3:GetObject", "*")
    assert simulate_probe(FakeIam("implicitDeny", ["aws:SourceIp"]), probe, {}, "5").missing_context == (
        "aws:SourceIp",
    )
    failed = simulate_probe(
        FakeIam(fail=RuntimeError("User arn:aws:iam::555566667777:user/x is not authorized")),
        probe,
        {},
        "555566667777",
    )
    assert failed.error == "RuntimeError" and failed.decision == ""


def test_run_probes_covers_every_probe():
    probes = generate_probes(snapshot("p6"), 25)
    results = run_probes(FakeIam(), probes, {}, "555566667777")
    assert [r.id for r in results] == [p.id for p in probes]
