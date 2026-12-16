"""The collector against a Moto-mocked account. Moto is not identical to AWS, but this proves the
plugins produce a Snapshot that loads and that the posture checks and graph builder can consume
without raising. The real end-to-end check is running `make collect`/`make scan` against the lab.
"""

import boto3
import pytest
from moto import mock_aws

from pathtrace.collect import collect_account
from pathtrace.posture.engine import run_checks


@pytest.fixture
def aws_env(monkeypatch, tmp_path):
    # The shared conftest already drops real-credential env vars; also point the config/credentials
    # files at empty temp paths so no real ~/.aws profile can be resolved under Moto.
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "credentials"))


@mock_aws
def test_collect_produces_a_loadable_snapshot_the_checks_can_read(aws_env):
    region = "us-east-1"
    # A tiny but representative account: an open SSH security group and a public-ish bucket.
    ec2 = boto3.client("ec2", region_name=region)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="pt-web", Description="web", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg,
        IpPermissions=[
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
        ],
    )
    s3 = boto3.client("s3", region_name=region)
    s3.create_bucket(Bucket="pt-customer-data-111122223333")
    iam = boto3.client("iam", region_name=region)
    iam.create_role(RoleName="web-role", AssumeRolePolicyDocument="{}")

    session = boto3.Session()
    snapshot, errors = collect_account(session, region)

    # The snapshot validates against the schema and every expected service key is present.
    assert snapshot.region == region
    for service in ("iam", "s3", "ec2_vpc", "ebs", "kms", "lambda", "apigw", "dynamodb", "rds", "logging"):
        assert service in snapshot.services, f"{service} missing (error: {errors.get(service)})"

    # The security group and bucket the plugins read are there, under the keys the engine expects.
    groups = snapshot.services["ec2_vpc"]["security_groups"]
    assert any(g["GroupId"] == sg for g in groups)
    assert any(b["Name"] == "pt-customer-data-111122223333" for b in snapshot.services["s3"]["buckets"])

    # The posture engine consumes the real-shaped snapshot and flags the open SSH group (C08).
    result = run_checks(snapshot)
    assert "C08" in {f.check_id for f in result.findings}
