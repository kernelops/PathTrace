"""Smoke test: every package in the planned layout imports."""

import importlib

import pytest

PACKAGES = [
    "pathtrace",
    "pathtrace.interfaces",
    "pathtrace.schemas",
    "pathtrace.collect",
    "pathtrace.normalise",
    "pathtrace.posture",
    "pathtrace.posture.checks",
    "pathtrace.iam_eval",
    "pathtrace.graph",
    "pathtrace.paths",
    "pathtrace.provenance",
    "pathtrace.detect",
    "pathtrace.respond",
    "pathtrace.respond.handlers",
    "pathtrace.enrich",
    "pathtrace.correlate",
    "pathtrace.patch",
    "pathtrace.verify",
    "pathtrace.agent",
    "pathtrace.agent.providers",
    "pathtrace.dashboard",
    "pathtrace.dashboard.pages",
    "pathtrace.report",
]


@pytest.mark.parametrize("name", PACKAGES)
def test_package_imports(name):
    assert importlib.import_module(name).__doc__
