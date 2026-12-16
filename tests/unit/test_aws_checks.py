"""AwsChecks (verifier V5/V6) with stubbed boto3 clients. The real Access Analyzer / IAM calls are
exercised live in experiment E6; here we check the request shape and the mapping of AWS answers.
Access Analyzer and SimulateCustomPolicy are not in Moto, so we stub the clients directly.
"""

from typing import Any

from pathtrace.schemas import Decision


class _Paginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        self._kwargs = kwargs
        return iter(self._pages)


class _FakeAA:
    def __init__(self):
        self.validate_pages = [{"findings": []}]
        self.no_new = {"result": "PASS"}
        self.not_granted = {"result": "PASS"}
        self.calls: list[tuple[str, dict]] = []

    def get_paginator(self, name):
        assert name == "validate_policy"
        return _Paginator(self.validate_pages)

    def check_no_new_access(self, **kw):
        self.calls.append(("check_no_new_access", kw))
        return self.no_new

    def check_access_not_granted(self, **kw):
        self.calls.append(("check_access_not_granted", kw))
        return self.not_granted


class _FakeIAM:
    def __init__(self):
        self.decision = "implicitDeny"
        self.calls: list[dict] = []

    def simulate_custom_policy(self, **kw):
        self.calls.append(kw)
        return {"EvaluationResults": [{"EvalDecision": self.decision}]}


class _FakeSession:
    def __init__(self, aa, iam):
        self._aa, self._iam = aa, iam

    def client(self, name, region_name=None):
        return self._aa if name == "accessanalyzer" else self._iam


def _checks(aa: Any = None, iam: Any = None):
    from pathtrace.verify.aws_checks import AwsChecks

    return AwsChecks(_FakeSession(aa or _FakeAA(), iam or _FakeIAM()), "ap-southeast-2")


def test_validate_policy_maps_findings():
    aa = _FakeAA()
    aa.validate_pages = [
        {
            "findings": [
                {"findingType": "SECURITY_WARNING", "issueCode": "PASS_ROLE_WITH_STAR", "findingDetails": "x"}
            ]
        }
    ]
    issues = _checks(aa=aa).validate_policy({"Version": "2012-10-17", "Statement": []}, "identity")
    assert len(issues) == 1
    assert issues[0].finding_type == "SECURITY_WARNING" and issues[0].blocking is True


def test_validate_policy_clean_is_empty():
    assert _checks().validate_policy({"Statement": []}, "identity") == []


def test_simulate_maps_decision():
    iam = _FakeIAM()
    iam.decision = "allowed"
    assert (
        _checks(iam=iam).simulate([{"Statement": []}], "s3:GetObject", "arn:aws:s3:::b/x") == Decision.ALLOW
    )
    iam.decision = "explicitDeny"
    assert _checks(iam=iam).simulate([{"Statement": []}], "s3:GetObject", "*") == Decision.EXPLICIT_DENY


def test_check_no_new_access_pass_and_fail():
    aa = _FakeAA()
    checks = _checks(aa=aa)
    assert checks.check_no_new_access({"Statement": []}, {"Statement": []}, "identity") is True
    aa.no_new = {"result": "FAIL"}
    assert checks.check_no_new_access({"Statement": []}, {"Statement": []}, "identity") is False
    # the request carried both documents and the policy type
    kw = aa.calls[0][1]
    assert (
        "newPolicyDocument" in kw and "existingPolicyDocument" in kw and kw["policyType"] == "IDENTITY_POLICY"
    )


def test_check_access_not_granted_passes_actions_and_resources():
    aa = _FakeAA()
    out = _checks(aa=aa).check_access_not_granted(
        {"Statement": []}, ["s3:GetObject"], "identity", ["arn:aws:s3:::b/*"]
    )
    assert out is True
    _, kw = aa.calls[0]
    assert kw["access"] == [{"actions": ["s3:GetObject"], "resources": ["arn:aws:s3:::b/*"]}]
