"""The min-cut baseline: a verified patch for every planted path, and the evidence bundle."""

import hashlib
import json

import pytest

from pathtrace.patch.baseline import BaselineGenerator, _trust_without
from pathtrace.patch.dsl import OP_NAMES
from pathtrace.schemas import Node, Snapshot
from pathtrace.verify.bundle import PENDING, write_bundle
from pathtrace.verify.checks import Verifier
from pathtrace.verify.pipeline import remediate, remediate_all
from pathtrace.verify.replay import ReplayItem
from tests.fakes.fake_aws_checks import FakeAwsChecks
from tests.unit.remediation_cases import (
    ACCOUNT,
    breach_names,
    generator,
    lab_snapshot,
    lab_verifier,
    make_snapshot,
)

V = lab_verifier()
RESULTS = remediate_all(V, generator(), V.before_paths)
ALL_FAMILIES = {f"P{n}" for n in range(1, 13)}


def planted(result):
    """The lab's labels on a path. Only a test may read them; the engine never does."""
    return {e.planted for e in result.path.edges if e.planted}


# ---------- every path gets a verified fix ----------


def test_the_baseline_verifies_a_patch_for_every_path_of_the_vuln_lab():
    assert len(RESULTS) == 24
    failed = [r.path.path_id for r in RESULTS if not r.verified]
    assert not failed, failed


def test_all_twelve_planted_path_families_are_covered():
    covered = set().union(*(planted(r) for r in RESULTS if r.verified))
    assert ALL_FAMILIES <= covered


def test_a_chosen_patch_passes_v0_to_v4_and_says_which_checks_did_not_run():
    for r in RESULTS:
        verdict = r.chosen.verdict  # type: ignore[union-attr]
        assert verdict.passed, (r.path.path_id, verdict.feedback)
        assert [verdict.check(i).status for i in ("V0", "V1", "V2", "V3", "V4")] == ["pass"] * 5
        assert verdict.check("V6").status == "skipped"  # no AWS checks offline


def test_with_aws_checks_the_same_patches_are_complete_for_iam_operations():
    fake = FakeAwsChecks()
    verifier = Verifier(V.snapshot, assumed_breach=breach_names(), replay=V.replay, aws_checks=fake)
    results = remediate_all(
        verifier, BaselineGenerator(V.snapshot, verifier.before_graph, V.replay), verifier.before_paths
    )
    assert all(r.verified for r in results)
    iam = [r for r in results if r.chosen.patch.ops[0].op.startswith("iam.policy")]  # type: ignore[union-attr]
    assert iam
    for r in iam:
        verdict = r.chosen.verdict  # type: ignore[union-attr]
        assert verdict.check("V5").status == "pass" and verdict.check("V6").status == "pass", r.path.path_id


def test_every_chosen_patch_uses_only_the_fourteen_operations_and_deletes_nothing():
    names = {op.op for r in RESULTS for op in r.chosen.patch.ops}  # type: ignore[union-attr]
    assert names <= set(OP_NAMES)
    assert names >= {
        "sg.revoke_ingress", "ec2.require_imdsv2", "apigw.require_authorizer", "lambda.url.set_auth",
        "iam.role.set_trust", "ebs.unshare_snapshot", "s3.set_public_access_block",
        "iam.policy.remove_statement", "iam.policy.restrict_resource",
    }  # fmt: skip
    assert all(1 <= len(r.chosen.patch.ops) <= 5 for r in RESULTS)  # type: ignore[union-attr]


def test_the_baseline_does_not_change_the_snapshot_it_was_given():
    before = json.dumps(V.snapshot.model_dump(mode="json"), sort_keys=True)
    remediate(V, generator(), V.before_paths[0])
    assert json.dumps(V.snapshot.model_dump(mode="json"), sort_keys=True) == before


# ---------- the first candidate that fails is not the end ----------


def test_when_the_cheapest_cut_breaks_normal_use_the_next_one_is_tried():
    p9 = next(r for r in RESULTS if planted(r) == {"P9"})
    assert len(p9.attempts) > 1 and not p9.attempts[0].verdict.passed
    assert p9.chosen.patch.ops[0].op == "iam.role.set_trust"  # type: ignore[union-attr]
    first = p9.attempts[0].verdict
    assert any(c.id in ("V1", "V3") for c in first.failed)


def test_pass_role_is_narrowed_to_what_the_developer_uses_instead_of_being_removed():
    p6 = next(r for r in RESULTS if planted(r) == {"P6"} and r.path.entry == "user:dev-priya")
    op = p6.chosen.patch.ops[0]  # type: ignore[union-attr]
    assert op.op == "iam.policy.restrict_resource"
    assert op.new_resources == [f"arn:aws:iam::{ACCOUNT}:role/pathtrace/pt-low-role"]


def test_candidates_come_cheapest_first_and_are_capped():
    path = next(p for p in V.before_paths if len(p.edges) >= 3)
    costs = [int(e.attrs["fix_cost"]) for e in generator().removable(path)]
    assert costs == sorted(costs)
    assert len(list(generator().candidates(path))) <= 12


def test_without_a_replay_set_the_baseline_has_nothing_to_narrow_to_and_v3_cannot_pass():
    bare = Verifier(V.snapshot, assumed_breach=breach_names(), replay=[])
    result = remediate(bare, BaselineGenerator(V.snapshot, bare.before_graph, []), bare.before_paths[0])
    assert not result.verified and all(a.verdict.check("V3").status == "skipped" for a in result.attempts)


def test_the_replay_decides_whether_a_cut_is_acceptable():
    """If data-role's read is normal use no fix may remove it. Drop the entry and that cut is allowed."""
    p9 = next(r for r in RESULTS if planted(r) == {"P9"}).path
    without = [i for i in V.replay if "data-role" not in i.principal]
    verifier = Verifier(V.snapshot, assumed_breach=breach_names(), replay=without)
    result = remediate(verifier, BaselineGenerator(V.snapshot, verifier.before_graph, without), p9)
    assert result.verified and len(result.attempts) <= 2


# ---------- the other labs ----------


@pytest.mark.parametrize("decoys", [frozenset(), frozenset(f"D{n}" for n in range(1, 7))])
def test_clean_and_near_miss_labs_have_nothing_to_fix(decoys):
    verifier = Verifier(make_snapshot(planted=frozenset(), decoys=decoys), assumed_breach=breach_names())
    assert verifier.before_paths == []


# ---------- editing a trust policy precisely ----------


def node(arn: str | None) -> Node:
    return Node(id="x", type="role", attrs={"arn": arn} if arn else {})


def trust(*statements: dict) -> dict:
    return {"Version": "2012-10-17", "Statement": list(statements)}


def allow(principal, **extra) -> dict:
    return {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole", **extra}


def test_an_external_wildcard_is_removed_and_the_account_itself_takes_its_place():
    new = _trust_without(trust(allow({"AWS": "*"})), "external-principal", node(None), ACCOUNT)
    assert new is not None
    (statement,) = new["Statement"]
    assert (
        statement["Principal"] == {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}
        and statement["Sid"] == "PathTraceOwnAccount"
    )


def test_other_accounts_go_and_services_and_our_own_account_stay():
    doc = trust(
        allow({"AWS": ["444455556666", f"arn:aws:iam::{ACCOUNT}:role/r", "arn:aws:iam::777788889999:root"]}),
        allow({"Service": "lambda.amazonaws.com"}),
    )
    new = _trust_without(doc, "external-principal", node(None), ACCOUNT)
    assert new is not None
    assert new["Statement"][0]["Principal"] == {"AWS": [f"arn:aws:iam::{ACCOUNT}:role/r"]}
    assert new["Statement"][1]["Principal"] == {"Service": "lambda.amazonaws.com"}
    assert len(new["Statement"]) == 2  # a service statement is an Allow, so no stand-in is added


def test_one_role_is_taken_out_of_a_trust_that_names_several():
    a, b = f"arn:aws:iam::{ACCOUNT}:role/a", f"arn:aws:iam::{ACCOUNT}:role/b"
    new = _trust_without(trust(allow({"AWS": [a, b]})), "role:a", node(a), ACCOUNT)
    assert new is not None and new["Statement"][0]["Principal"] == {"AWS": [b]}


def test_a_trust_that_lets_the_whole_account_in_cannot_be_narrowed_to_one_principal():
    a = f"arn:aws:iam::{ACCOUNT}:role/a"
    assert (
        _trust_without(trust(allow({"AWS": f"arn:aws:iam::{ACCOUNT}:root"})), "role:a", node(a), ACCOUNT)
        is None
    )
    assert _trust_without(trust(allow({"AWS": "*"})), "role:a", node(a), ACCOUNT) is None


def test_a_trust_that_does_not_name_the_source_is_left_alone():
    a = f"arn:aws:iam::{ACCOUNT}:role/a"
    other = f"arn:aws:iam::{ACCOUNT}:role/other"
    assert _trust_without(trust(allow({"AWS": other})), "role:a", node(a), ACCOUNT) is None


def test_deny_statements_and_conditions_are_kept():
    deny = {"Effect": "Deny", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}
    guarded = allow({"AWS": "444455556666"}, Condition={"StringEquals": {"sts:ExternalId": "x"}})
    new = _trust_without(trust(deny, guarded), "external-principal", node(None), ACCOUNT)
    assert new is not None and new["Statement"][0] == deny
    assert [s.get("Sid") for s in new["Statement"]] == [None, "PathTraceOwnAccount"]


# ---------- the evidence bundle ----------


def one_run():
    result = next(r for r in RESULTS if planted(r) == {"P5"})
    return result.chosen


def test_a_bundle_holds_the_files_a_reviewer_needs_and_a_manifest_with_hashes(tmp_path):
    folder = write_bundle(tmp_path, V, one_run())
    names = sorted(p.name for p in folder.iterdir())
    assert names == [
        "diff.json",
        "graph_after.json",
        "graph_before.json",
        "manifest.json",
        "patch.json",
        "paths_after.json",
        "paths_before.json",
        "replay.json",
        "verdict.json",
    ]
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    assert (
        manifest["passed"] is True and manifest["complete"] is False and manifest["pending"] == list(PENDING)
    )
    for name, digest in manifest["sha256"].items():
        assert hashlib.sha256((folder / name).read_bytes()).hexdigest() == digest, name


def test_the_diff_says_what_the_patch_removed():
    run = one_run()
    from pathtrace.verify.bundle import diff_json

    diff = diff_json(V.before_graph, run.after_graph, V.before_paths, run.after_paths)
    assert run.patch.target_path in diff["paths_removed"] and not diff["paths_added"]
    assert any(line.startswith("exposes internet -> s3:pt-public-assets") for line in diff["edges_removed"])


def test_a_bundle_carries_no_raw_evidence_and_no_answer_key(tmp_path):
    folder = write_bundle(tmp_path, V, one_run())
    for name in ("graph_before.json", "graph_after.json", "paths_before.json", "paths_after.json"):
        text = (folder / name).read_text(encoding="utf-8")
        assert "pathtrace:planted" not in text and '"planted"' not in text, name
    graph = json.loads((folder / "graph_before.json").read_text(encoding="utf-8"))
    assert all("evidence" not in n for n in graph["nodes"]) and all(
        "evidence" not in e for e in graph["edges"]
    )


def test_a_patch_that_never_applied_has_no_bundle(tmp_path):
    loose = {
        "patch_id": "x",
        "target_path": "path-nope",
        "generator": "baseline",
        "rationale": "r",
        "ops": [{"op": "ec2.require_imdsv2", "instance": "i-web"}],
    }
    run = V.run_detailed(loose)
    with pytest.raises(ValueError, match="nothing to bundle"):
        write_bundle(tmp_path, V, run)


def test_the_baseline_and_the_verifier_never_read_the_planted_tag():
    from pathlib import Path

    root = Path(__file__).resolve().parents[2] / "src" / "pathtrace"
    for folder in ("patch", "verify"):
        for path in (root / folder).glob("*.py"):
            text = path.read_text(encoding="utf-8")
            assert "pathtrace:planted" not in text and ".planted" not in text, path.name


def test_replay_items_are_plain_data():
    assert ReplayItem("a", "b", "c").source == "manual"
    assert isinstance(lab_snapshot(), Snapshot)
