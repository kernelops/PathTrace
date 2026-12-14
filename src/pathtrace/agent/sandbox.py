"""The agent holds no AWS credentials (phase S8, task S8.1; build.md Phase 8 step 6).

An LLM that has read hostile text must not be able to reach AWS, so the agent process is given nothing to
reach it with. This module makes that a checked fact instead of a habit:

* `without_aws_credentials()` removes every `AWS_*` variable for the length of a run, points the shared
  credentials and config files at the null device, and turns off the instance-metadata fallback, so
  `boto3.Session().get_credentials()` finds nothing.
* `credentials_visible()` asks the same question the test asks: is there any way for boto3 to authenticate?
* `ensure_no_aws_credentials()` raises `AgentHasCredentials` when there is. The agent calls it before every
  run and fails closed.

The agent's tools read a saved snapshot and graph and import neither boto3 nor botocore; a test checks that.
This module is the one place in the package that imports boto3, and only to ask whether credentials exist.
"""

import os
from collections.abc import Iterator
from contextlib import contextmanager

CREDENTIAL_VARIABLES = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_ROLE_ARN",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
)


class AgentHasCredentials(RuntimeError):  # noqa: N818 - reads better at the raise site
    """The process could authenticate to AWS, so the agent will not run."""


def credentials_visible() -> bool:
    """True when boto3 could find credentials in this process."""
    if any(os.environ.get(name) for name in CREDENTIAL_VARIABLES):
        return True
    try:
        import boto3
    except ImportError:  # no boto3 in the process, so nothing to authenticate with
        return False
    return boto3.Session().get_credentials() is not None


def ensure_no_aws_credentials() -> None:
    if credentials_visible():
        raise AgentHasCredentials("this process can authenticate to AWS; the agent runs without credentials")


@contextmanager
def without_aws_credentials() -> Iterator[None]:
    """Hide every AWS credential source for the length of the block, then put the environment back."""
    saved = {k: v for k, v in os.environ.items() if k.startswith("AWS_")}
    for key in saved:
        del os.environ[key]
    os.environ["AWS_SHARED_CREDENTIALS_FILE"] = os.devnull
    os.environ["AWS_CONFIG_FILE"] = os.devnull
    os.environ["AWS_EC2_METADATA_DISABLED"] = "true"
    try:
        ensure_no_aws_credentials()
        yield
    finally:
        for key in [k for k in os.environ if k.startswith("AWS_")]:
            del os.environ[key]
        os.environ.update(saved)
