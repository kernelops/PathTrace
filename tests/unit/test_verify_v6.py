"""V6 on the Free plan: Access Analyzer `Check*` calls for policy fixes, none for a network fix."""

from pathtrace import interfaces
from pathtrace.schemas import Decision
from tests.fakes.fake_aws_checks import FakeAwsChecks
from tests.unit.remediation_cases import make_verifier, patch
from tests.unit.test_verify import P6, PASSROLE, SSH_PATH, WORLD_SSH, status


def verdict_for(fake: FakeAwsChecks, path=P6, op=PASSROLE):
    return make_verifier(aws_checks=fake).run(patch(path, op))


# ---------- the interface ----------


def test_reachability_analyzer_is_no_longer_part_of_the_aws_checks():
    assert not hasattr(interfaces.AwsChecks, "reachability")
    assert not hasattr(FakeAwsChecks(), "reachability")
    assert {"check_no_new_access", "check_access_not_granted"} <= set(dir(interfaces.AwsChecks))


def test_the_verifier_has_no_live_switch_any_more():
    import inspect

    from pathtrace.verify.checks import Verifier

    assert "live" not in inspect.signature(Verifier).parameters


# ---------- policy fixes ----------


def test_a_policy_fix_asks_for_new_access_and_for_each_needed_permission():
    fake = FakeAwsChecks()
    verdict = verdict_for(fake)
    assert status(verdict, "V6") == "pass" and verdict.passed and verdict.complete, verdict.feedback
    assert fake.calls.count("check_no_new_access") == 1  # the one document the patch wrote
    assert fake.calls.count("check_access_not_granted") == fake.calls.count("simulate") >= 1


def test_each_needed_permission_is_asked_alone_with_its_resource():
    fake = FakeAwsChecks(access_not_granted=False)  # nothing is gone, so every permission gets asked about
    verdict_for(fake)
    assert fake.asked and all(len(actions) == 1 and len(resources) == 1 for actions, resources in fake.asked)
    assert {a for (a,), _ in fake.asked} >= {"iam:PassRole", "lambda:CreateFunction"}
    assert all(resource for _, (resource,) in fake.asked)


def test_new_access_found_by_access_analyzer_fails_v6():
    verdict = verdict_for(FakeAwsChecks(no_new_access=False))
    assert status(verdict, "V6") == "fail" and not verdict.passed
    assert "new access" in str(verdict.check("V6").reason)


def test_access_that_access_analyzer_still_finds_fails_v6_even_when_the_simulator_agrees():
    verdict = verdict_for(FakeAwsChecks(simulate_result=Decision.IMPLICIT_DENY, access_not_granted=False))
    assert status(verdict, "V6") == "fail" and "Access Analyzer still finds" in str(
        verdict.check("V6").reason
    )


def test_the_simulator_still_failing_the_fix_is_reported_next_to_access_analyzer():
    verdict = verdict_for(FakeAwsChecks(simulate_result=Decision.ALLOW, access_not_granted=False))
    reason = str(verdict.check("V6").reason)
    assert "simulator still allows" in reason and "Access Analyzer still finds" in reason


def test_removing_one_needed_permission_is_enough_because_an_escalation_needs_all_of_them():
    class OnlyPassRoleIsGone(FakeAwsChecks):
        def check_access_not_granted(self, doc, actions, kind, resources=()):
            super().check_access_not_granted(doc, actions, kind, resources)
            return actions == ["iam:PassRole"]  # CreateFunction and InvokeFunction are still granted

    assert status(verdict_for(OnlyPassRoleIsGone()), "V6") == "pass"


def test_a_document_without_a_before_copy_is_not_asked_about_new_access():
    from pathtrace.patch.apply_snapshot import ChangedDocument

    document = ChangedDocument(0, "iam.role.set_trust", "trust policy of r", "resource", {"Statement": []})
    assert document.before is None  # the field is optional, so older callers still work


# ---------- network fixes ----------


def test_a_network_fix_has_v6_skipped_with_the_reason_and_still_passes_v0_to_v4():
    fake = FakeAwsChecks()
    verdict = make_verifier(aws_checks=fake).run(patch(SSH_PATH, WORLD_SSH))
    reason = str(verdict.check("V6").reason)
    assert status(verdict, "V6") == "skipped" and verdict.passed and not verdict.complete
    assert "Reachability Analyzer is not available" in reason and "live re-attack" in reason
    assert fake.calls == []  # AWS was not asked anything: it has nothing to say about this change


def test_a_policy_fix_does_not_carry_the_network_note():
    verdict = verdict_for(FakeAwsChecks())
    assert "live re-attack" not in str(verdict.check("V6").reason)  # no network operation in this patch


def test_without_aws_checks_v6_is_still_skipped_offline():
    verdict = make_verifier().run(patch(P6, PASSROLE))
    assert status(verdict, "V6") == "skipped" and "offline" in str(verdict.check("V6").reason)
