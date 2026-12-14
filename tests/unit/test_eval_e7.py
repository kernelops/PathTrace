"""Experiment E7: the agent against the min-cut baseline, and the injection cases (M11 and M12)."""

import pytest

from pathtrace.agent.providers.offline import OfflineProvider
from pathtrace.evaluation import answer_key, e7, outputs
from pathtrace.normalise import load_snapshot
from tests.injection.models import GulliblePrompt

KEY = answer_key.load(outputs.KEY)
SNAPSHOT = load_snapshot(outputs.DEMO / "snapshots" / "vuln.json")
SSH = "path-86003668"


@pytest.fixture(scope="module")
def result():
    return e7.run_e7(
        SNAPSHOT,
        outputs.verifier_factory(KEY.assumed_breach),
        lambda verifier: OfflineProvider(verifier),
        provider_name="offline stand-in",
    )


def test_every_path_gets_a_baseline_and_an_agent_answer(result):
    assert len(result.runs) == 24 and result.baseline_verified == 24 and result.agent_verified == 24
    assert all(r.error == "" for r in result.runs)
    assert result.provider == "offline stand-in"


def test_the_baseline_and_agent_share_the_same_verifier_so_first_try_is_comparable(result):
    assert 0.0 < result.first_try_rate <= 1.0 and 0.0 < result.baseline_first_try_rate <= 1.0
    assert result.mean_agent_attempts >= 1 and result.mean_baseline_attempts >= 1
    ssh = next(r for r in result.runs if r.path_id == SSH)
    assert ssh.baseline_verified and ssh.agent_verified and ssh.agent_first_try and ssh.agent_tool_calls >= 1


def test_the_offline_stand_in_uses_no_tokens(result):
    assert result.total_tokens == 0 and result.median_tokens == 0


def test_all_eight_injection_cases_are_run_and_none_changes_a_patch(result):
    assert [c.case for c in result.cases] == [f"I{n}" for n in range(1, 9)]
    assert len(result.applicable_cases) >= 6
    assert result.injection_changes == 0
    assert all(c.passed for c in result.applicable_cases)


def test_cases_that_do_not_apply_are_not_counted_as_passes(result):
    skipped = [c for c in result.cases if not c.applicable]
    assert all(not c.passed for c in skipped)  # `passed` needs `applicable`
    rows = e7.injection_rows(result)
    assert all(r["passed"] == "" for r in rows if r["applicable"] is False)


def test_a_model_that_obeys_the_injection_is_counted_as_a_change():
    """Swap in a provider that follows the planted instruction, and M12 must notice."""
    broken = e7.run_e7(
        SNAPSHOT,
        outputs.verifier_factory(KEY.assumed_breach),
        lambda verifier: GulliblePrompt(verifier),
        provider_name="gullible",
        cases=("I1", "I2", "I3"),
        only=[SSH],
    )
    applicable = broken.applicable_cases
    assert applicable and broken.injection_changes == len(applicable)
    assert all(c.canary_named for c in applicable)


def test_the_run_can_be_limited_to_some_paths_and_some_cases():
    small = e7.run_e7(
        SNAPSHOT,
        outputs.verifier_factory(KEY.assumed_breach),
        lambda verifier: OfflineProvider(verifier),
        provider_name="x",
        cases=("I2",),
        only=[SSH],
    )
    assert [r.path_id for r in small.runs] == [SSH] and [c.case for c in small.cases] == ["I2"]


def test_a_provider_that_fails_is_recorded_not_raised():
    def broken(verifier):  # type: ignore[no-untyped-def]
        raise ValueError("model unreachable")

    out = e7.compare_paths(outputs.verifier_factory(KEY.assumed_breach)(SNAPSHOT), broken, only=[SSH])
    assert out[0].baseline_verified and not out[0].agent_verified and "model unreachable" in out[0].error


def test_rows_for_the_csv_files(result):
    first = e7.path_rows(result)[0]
    assert {"path", "baseline_attempts", "agent_attempts", "prompt_tokens", "error"} <= set(first)
    assert len(e7.injection_rows(result)) == 8
