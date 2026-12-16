"""Shared pytest setup. Tests never reach real AWS: credentials are fake and any profile is dropped."""

import pytest


@pytest.fixture(autouse=True)
def fake_aws_env(monkeypatch):
    # Drop everything that could make botocore resolve (or try to refresh) real credentials. In
    # particular AWS_CREDENTIAL_EXPIRATION: if a developer has sourced deployer_env.sh, that variable
    # is still set and makes botocore treat even these fake keys as expired and attempt a refresh.
    for key in (
        "AWS_PROFILE",
        "AWS_DEFAULT_PROFILE",
        "AWS_SESSION_TOKEN",
        "AWS_SECURITY_TOKEN",
        "AWS_CREDENTIAL_EXPIRATION",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "ap-southeast-2")
