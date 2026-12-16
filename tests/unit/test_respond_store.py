"""The DynamoDB table of the response plane, on Moto (phase N6)."""

from datetime import timedelta

import pytest
from moto import mock_aws

from pathtrace.correlate.index import PathIndex
from pathtrace.respond.otx import DynamoOtxCache, api_key, build_client
from tests.fakes.fake_response_plane import Plane
from tests.unit.correlate_cases import p1


@pytest.fixture
def plane():
    with mock_aws():
        yield Plane.build()


# ---------- runs ----------


def test_a_run_is_written_once_and_a_duplicate_delivery_is_refused(plane):
    store = plane.rt.store
    run = {"key": "PT-D03:e1", "run_id": "run-1", "t0": "2026-12-14T11:59:30.000Z", "status": "received"}
    assert store.put_run(run["key"], run) is True
    assert store.put_run(run["key"], {**run, "status": "other"}) is False
    assert store.get_run("PT-D03:e1")["status"] == "received"


def test_a_saved_run_replaces_the_old_one_and_listing_is_oldest_first(plane):
    store = plane.rt.store
    for n, t0 in enumerate(["2026-12-14T11:59:30.000Z", "2026-12-14T11:58:00.000Z"]):
        store.put_run(f"k{n}", {"key": f"k{n}", "run_id": f"run-{n}", "t0": t0, "status": "received"})
    store.save_run({"key": "k0", "run_id": "run-0", "t0": "2026-12-14T11:59:30.000Z", "status": "done"})
    runs = store.list_runs()
    assert [r["run_id"] for r in runs] == ["run-1", "run-0"]
    assert runs[1]["status"] == "done"


def test_a_run_that_expired_is_gone_even_though_dynamodb_has_not_deleted_it_yet(plane):
    store = plane.rt.store
    store.put_run("k", {"key": "k", "run_id": "r", "t0": "x", "status": "received"})
    plane.clock.advance(91 * 86400)
    assert store.get_run("k") is None
    assert store.list_runs() == []
    assert store.put_run("k", {"key": "k", "run_id": "r2", "t0": "x", "status": "received"}) is True


# ---------- cooldown and the cap ----------


def test_a_resource_can_be_claimed_once_per_cooldown(plane):
    store = plane.rt.store
    assert store.in_cooldown("revoke_sg_rule", "sg-1") is False
    assert store.claim_cooldown("revoke_sg_rule", "sg-1", 600) is True
    assert store.in_cooldown("revoke_sg_rule", "sg-1") is True
    assert store.claim_cooldown("revoke_sg_rule", "sg-1", 600) is False
    assert store.claim_cooldown("revoke_sg_rule", "sg-2", 600) is True  # another resource
    assert store.claim_cooldown("start_logging", "sg-1", 600) is True  # another action


def test_the_cooldown_ends(plane):
    store = plane.rt.store
    store.claim_cooldown("revoke_sg_rule", "sg-1", 600)
    plane.clock.advance(599)
    assert store.claim_cooldown("revoke_sg_rule", "sg-1", 600) is False
    plane.clock.advance(2)
    assert store.in_cooldown("revoke_sg_rule", "sg-1") is False
    assert store.claim_cooldown("revoke_sg_rule", "sg-1", 600) is True


def test_the_action_cap_allows_exactly_the_cap_per_hour(plane):
    store = plane.rt.store
    assert [store.take_action_slot(3) for _ in range(5)] == [True, True, True, False, False]
    plane.clock.advance(3600)
    assert store.take_action_slot(3) is True  # a new hour


# ---------- approvals ----------


def test_an_approval_can_be_used_once(plane):
    store = plane.rt.store
    store.put_approval("abc", {"token": "t", "run_key": "k"}, ttl=900)
    assert store.pop_approval("abc") == {"token": "t", "run_key": "k"}
    assert store.pop_approval("abc") is None


def test_an_approval_after_its_time_is_not_honoured(plane):
    store = plane.rt.store
    store.put_approval("abc", {"token": "t"}, ttl=900)
    plane.clock.advance(901)
    assert store.pop_approval("abc") is None


def test_an_unknown_approval_is_none(plane):
    assert plane.rt.store.pop_approval("nope") is None


# ---------- the poller's memory ----------


def test_seen_ids_are_remembered_for_their_ttl(plane):
    store = plane.rt.store
    store.remember([f"e{n}" for n in range(60)], ttl=2700)  # more than one batch of 25
    assert store.known(["e0", "e59", "zzz"]) == {"e0", "e59"}
    plane.clock.advance(2701)
    assert store.known(["e0", "e59"]) == set()


def test_known_handles_more_than_one_batch_of_ids(plane):
    store = plane.rt.store
    ids = [f"e{n}" for n in range(230)]
    store.remember(ids, ttl=60)
    assert store.known(ids) == set(ids)


def test_the_watermark_only_moves_forward(plane):
    store = plane.rt.store
    assert store.get_watermark() is None
    later = plane.clock() + timedelta(minutes=5)
    store.set_watermark(later)
    store.set_watermark(plane.clock())  # older: ignored
    assert store.get_watermark() == later


# ---------- paths and context ----------


def test_a_path_index_round_trips_through_the_table(plane):
    document = p1()[2].to_dict()
    items = plane.rt.store.put_paths("scan-1", document)
    assert items == len(document["paths"]) + 1 + 1  # the paths, one chunk of nodes, the header
    again = plane.rt.store.get_paths()
    assert PathIndex.from_dict(again).to_dict() == PathIndex.from_dict(document).to_dict()


def test_uploading_a_new_scan_replaces_the_old_one_and_removes_its_items(plane):
    store = plane.rt.store
    document = p1()[2].to_dict()
    store.put_paths("scan-1", document)
    store.put_paths("scan-2", {**document, "paths": document["paths"][:1]})
    assert len(store.get_paths()["paths"]) == 1
    assert store.query("PATH#scan-1") == []


def test_no_upload_means_no_index(plane):
    assert plane.rt.store.get_paths() is None
    assert plane.rt.path_index() is None


def test_the_context_round_trips(plane):
    plane.rt.store.put_context({"account_id": "111122223333", "secret_readers": ["a", "b"]})
    ctx = plane.rt.context()
    assert ctx.account_id == "111122223333" and ctx.secret_readers == {"a", "b"}
    assert ctx.privileged_roles is None  # unknown, so the rules that need it are reported as skipped


# ---------- OTX ----------


def test_the_otx_cache_keeps_an_answer_until_it_expires(plane):
    cache = DynamoOtxCache(plane.rt.store)
    assert cache.get("198.51.100.7") is None
    cache.put("198.51.100.7", {"pulses": 3, "names": ["x"], "tags": []}, ttl_hours=24)
    assert cache.get("198.51.100.7")["pulses"] == 3
    plane.clock.advance(24 * 3600 + 1)
    assert cache.get("198.51.100.7") is None


def test_the_otx_key_is_read_from_secrets_manager_and_an_empty_one_means_off(plane):
    plane.settings = plane.aws.settings
    assert api_key(plane.aws) is None  # no secret configured
    secrets = plane.aws.client("secretsmanager")
    plane.aws.settings = type(plane.aws.settings)(
        **{**plane.aws.settings.__dict__, "otx_secret_id": "pathtrace/otx"}
    )
    secrets.create_secret(Name="pathtrace/otx", SecretString='{"api_key": ""}')
    assert api_key(plane.aws) is None and build_client(plane.aws, plane.rt.store) is None
    secrets.put_secret_value(SecretId="pathtrace/otx", SecretString='{"api_key": " k-123 "}')
    assert api_key(plane.aws) == "k-123"
    secrets.put_secret_value(SecretId="pathtrace/otx", SecretString="bare-key")
    assert api_key(plane.aws) == "bare-key"
    assert build_client(plane.aws, plane.rt.store) is not None


def test_an_unreadable_secret_means_off(plane):
    plane.aws.settings = type(plane.aws.settings)(
        **{**plane.aws.settings.__dict__, "otx_secret_id": "missing"}
    )
    assert api_key(plane.aws) is None
