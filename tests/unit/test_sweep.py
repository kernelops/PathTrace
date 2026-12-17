"""The sweeper lists anything billed while idle, and tolerates services a policy blocks (the Free-plan
SCP denies GuardDuty, WAF and others). A blocked service holds nothing billable, so it is skipped, not
a failure."""

from botocore.exceptions import ClientError

from pathtrace.collect.sweep import find_billable


def denied(operation: str) -> ClientError:
    error = {"Error": {"Code": "AccessDeniedException", "Message": "explicit deny in an SCP"}}
    return ClientError(error, operation)


class SweepClient:
    """A fake AWS client: canned answers per method, or a raised error for a blocked one."""

    def __init__(self, service, answers, blocked):
        self.service = service
        self.answers = answers
        self.blocked = blocked

    def get_paginator(self, op):
        client = self

        class Pager:
            def paginate(self, **kwargs):
                if op in client.blocked:
                    raise denied(op)
                return [client.answers.get(op, {})]

        return Pager()

    def __getattr__(self, method):
        def call(**kwargs):
            if method in self.blocked:
                raise denied(method)
            return self.answers.get(method, {})

        return call


class SweepSession:
    def __init__(self, per_service):
        self.per_service = per_service

    def client(self, service, region_name=None, config=None):
        answers, blocked = self.per_service.get(service, ({}, set()))
        return SweepClient(service, answers, blocked)


def test_a_running_instance_and_idle_eip_are_reported():
    session = SweepSession(
        {
            "ec2": (
                {
                    "describe_instances": {
                        "Reservations": [{"Instances": [{"InstanceId": "i-1", "State": {"Name": "running"}}]}]
                    },
                    "describe_addresses": {"Addresses": [{"AllocationId": "eipalloc-1"}]},
                },
                set(),
            ),
        }
    )
    rows, skipped = find_billable(session, "ap-southeast-2")
    kinds = {r["kind"] for r in rows}
    assert "ec2 instance" in kinds and "elastic ip (idle)" in kinds
    assert skipped == []


def test_a_terminated_instance_and_associated_eip_are_not_reported():
    session = SweepSession(
        {
            "ec2": (
                {
                    "describe_instances": {
                        "Reservations": [
                            {"Instances": [{"InstanceId": "i-2", "State": {"Name": "terminated"}}]}
                        ]
                    },
                    "describe_addresses": {
                        "Addresses": [{"AllocationId": "eipalloc-2", "AssociationId": "a"}]
                    },
                },
                set(),
            ),
        }
    )
    rows, _ = find_billable(session, "ap-southeast-2")
    assert rows == []


def test_a_blocked_service_is_skipped_not_a_failure():
    session = SweepSession(
        {
            "guardduty": ({}, {"list_detectors"}),
            "wafv2": ({}, {"list_web_acls"}),
            "ec2": ({"describe_volumes": {"Volumes": [{"VolumeId": "vol-1", "Size": 8}]}}, set()),
        }
    )
    rows, skipped = find_billable(session, "ap-southeast-2")
    assert [r["kind"] for r in rows] == ["ebs volume"]
    assert "guardduty" in skipped and "wafv2" in skipped


def test_an_empty_account_sweeps_clean():
    rows, skipped = find_billable(SweepSession({}), "ap-southeast-2")
    assert rows == [] and skipped == []


class CostSession(SweepSession):
    def client(self, service, region_name=None, config=None):
        if service == "ce":
            groups = [
                {"Keys": ["Amazon EC2"], "Metrics": {"UnblendedCost": {"Amount": "0.42"}}},
                {"Keys": ["Amazon S3"], "Metrics": {"UnblendedCost": {"Amount": "0"}}},
            ]
            return SweepClient("ce", {"get_cost_and_usage": {"ResultsByTime": [{"Groups": groups}]}}, set())
        return super().client(service, region_name, config)


def test_hygiene_file_fits_the_dashboard_contract(tmp_path):
    import argparse
    import json

    from pathtrace.cli import _write_hygiene
    from pathtrace.dashboard.inputs import HygieneFile

    out = tmp_path / "hygiene.json"
    args = argparse.Namespace(out=str(out), region="ap-southeast-2", spend=True, budget=20.0)
    rows = [{"kind": "ebs volume", "id": "vol-1", "note": "8 GiB"}]
    _write_hygiene(args, CostSession({}), rows)
    parsed = HygieneFile.model_validate(json.loads(out.read_text(encoding="utf-8")))
    assert parsed.resources[0].type == "ebs volume"
    assert parsed.spend.month_to_date_usd == 0.42 and parsed.spend.by_service == {"Amazon EC2": 0.42}
