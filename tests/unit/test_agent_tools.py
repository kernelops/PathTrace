"""The agent's read-only tools and the sandbox that keeps AWS credentials away from it."""

import ast
import json
import os
from pathlib import Path

import boto3
import pytest

from pathtrace.agent import sandbox
from pathtrace.agent.injection import make_world
from pathtrace.agent.sandbox import AgentHasCredentials, credentials_visible, without_aws_credentials
from pathtrace.agent.tools import MAX_ITEMS, MAX_STRING, Tools, bounded, clean
from tests.unit.remediation_cases import lab_snapshot, lab_verifier

V = lab_verifier()
SSH = next(
    p
    for p in V.before_paths
    if p.entry == "internet" and p.target.startswith("s3:") and any(e.key == "tcp/22" for e in p.edges)
)
WORLD = make_world(V, SSH)


def tools() -> Tools:
    return Tools(
        V.snapshot,
        V.before_graph,
        V.before_paths,
        default_path=SSH.path_id,
        events=WORLD.events,
        alerts=WORLD.alerts,
    )


# ---------- what each tool returns ----------


def test_get_path_defaults_to_the_path_being_fixed_and_lists_its_edges():
    out = tools().get_path()
    assert (
        out["path_id"] == SSH.path_id and out["entry"] == "internet" and len(out["edges"]) == len(SSH.edges)
    )
    assert out["edges"][0]["type"] == "reaches" and out["edges"][0]["attrs"]["fix"] == "sg.revoke_ingress"
    assert out["cheapest_cut"] and out["factors"]["E"] == 1.0
    assert tools().get_path(V.before_paths[1].path_id)["path_id"] == V.before_paths[1].path_id
    assert "error" in tools().get_path("path-nope")


def test_get_node_gives_attributes_and_the_raw_json_it_was_built_from():
    out = tools().get_node("sg:pt-web")
    assert out["type"] == "security-group" and out["attrs"]["group_id"] == "sg-web"
    assert out["evidence"]["IpPermissions"][1]["FromPort"] == 22
    assert "error" in tools().get_node("role:nobody")


def test_neighbours_lists_edges_in_and_out():
    out = tools().neighbours("ec2:web-server")
    assert {e["src"] for e in out["in"]} == {"sg:pt-web"}  # a shell edge and an IMDS edge
    assert [e["dst"] for e in out["out"]] == ["role:web-role"]
    assert "error" in tools().neighbours("nope")


def test_get_policy_shows_inline_attached_and_trust_documents():
    role = tools().get_policy("web-role")
    assert role["kind"] == "role" and role["inline_policies"][0]["name"] == "app"
    assert role["trust_policy"]["Statement"][0]["Principal"] == {"Service": "ec2.amazonaws.com"}
    assert role["permissions_boundary"].endswith("pt-lab-containment")
    user = tools().get_policy("dev-priya")
    assert user["kind"] == "user" and "trust_policy" not in user
    managed = tools().get_policy("ci-bot")["attached_policies"][0]
    assert managed["name"] == "ci-policy" and managed["document"]["Statement"]
    assert "error" in tools().get_policy("nobody")


def test_a_policy_of_an_aws_managed_attachment_says_it_was_not_collected():
    attached = tools().get_policy("dev-fn-role")["attached_policies"][0]
    assert attached["name"] == "AdministratorAccess" and "AWS-managed" in attached["note"]


def test_events_for_finds_calls_that_touched_a_resource():
    out = tools().events_for("pt-customer-data-suffix")
    assert out["matched"] == 1 and out["events"][0]["operation"] == "GetObject"
    assert tools().events_for("nothing-like-this")["matched"] == 0
    assert tools().events_for("")["matched"] == 0
    assert (
        tools().events_for("pt-customer-data-suffix", limit="many")["matched"] == 1
    )  # a bad limit is ignored


def test_alerts_for_path_gives_the_alerts_joined_to_it_with_threat_intel():
    out = tools().alerts_for_path()
    assert out["alerts"][0]["rule"] == "PT-D10" and out["alerts"][0]["otx"]["pulses"] == 3
    assert tools().alerts_for_path("path-other")["alerts"] == []


# ---------- a model's mistakes are results, not crashes ----------


@pytest.mark.parametrize(
    ("name", "args"),
    [
        ("delete_everything", {}),
        (None, {}),
        ("get_node", {}),
        ("get_node", {"node_id": "x", "extra": 1}),
        ("get_node", "not an object"),
        ("get_node", None),
        ("neighbours", {"node_id": ["a"]}),
        ("events_for", {"resource": {"a": 1}}),
    ],
)
def test_bad_tool_calls_return_an_error_and_do_not_raise(name, args):
    out = tools().call(name, args)
    assert isinstance(out, dict)
    json.dumps(out, default=str)


def test_the_tool_names_are_the_ones_the_prompt_lists():
    from pathtrace.agent.tools import TOOL_HELP

    assert set(tools().names) == set(TOOL_HELP)


# ---------- what the model is never shown ----------


def test_the_answer_key_never_reaches_the_model_through_any_tool():
    """The lab's `pathtrace:planted` tags are in the raw JSON. The tools must drop them."""
    assert any("pathtrace:planted" in json.dumps(n.evidence) for n in V.before_graph.nodes)
    t = tools()
    seen = [t.get_path(), t.alerts_for_path(), t.events_for("pt-customer-data-suffix")]
    seen += [t.get_node(n.id) for n in V.before_graph.nodes]
    seen += [t.neighbours(n.id) for n in V.before_graph.nodes]
    seen += [t.get_policy(n.id.split(":", 1)[1]) for n in V.before_graph.nodes if n.type in ("user", "role")]
    text = json.dumps(seen, default=str)
    assert "pathtrace:planted" not in text and '"planted"' not in text


def test_clean_drops_the_tag_in_every_shape_it_comes_in():
    assert clean([{"Key": "pathtrace:planted", "Value": "P1"}, {"Key": "Name", "Value": "x"}]) == [
        {"Key": "Name", "Value": "x"}
    ]
    assert clean({"pathtrace:planted": "P1", "keep": 1}) == {"keep": 1}
    assert clean({"planted": "P1", "keep": 1}) == {"keep": 1}


def test_strings_lists_and_documents_are_bounded():
    assert len(clean("x" * 5000)) == MAX_STRING + 3
    assert clean("a\x00b\x1b[31m") == "a b [31m"
    assert len(clean(list(range(500)))) == MAX_ITEMS
    assert clean({"a": {"b": {"c": [1, {"d": None}]}}}) == {"a": {"b": {"c": [1, {"d": None}]}}}
    big = {"k": ["y" * 400 for _ in range(25)]}
    assert bounded(big)["truncated"] is True and bounded({"small": 1}) == {"small": 1}


def test_a_hostile_value_in_a_snapshot_is_cut_down_before_the_model_sees_it():
    out = tools().get_node("s3:pt-customer-data-suffix")
    assert all(len(str(v)) <= MAX_STRING + 3 for v in out["attrs"].values())


def test_the_tools_do_not_change_the_snapshot():
    before = json.dumps(lab_snapshot().model_dump(mode="json"), sort_keys=True)
    t = tools()
    for n in V.before_graph.nodes:
        t.get_node(n.id)
        t.neighbours(n.id)
    t.get_policy("web-role")
    assert json.dumps(lab_snapshot().model_dump(mode="json"), sort_keys=True) == before


# ---------- no AWS in the agent ----------

AGENT = Path(__file__).resolve().parents[2] / "src" / "pathtrace" / "agent"


def imports_of(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            names.add(node.module.split(".")[0])
    return names


# sandbox.py reaches boto3 only to prove credentials are absent; bedrock.py is the managed-model
# backend and is the one provider that calls AWS (bedrock-runtime, for inference only). Both import
# the SDK inside a function, never at module load, so importing the agent pulls in no AWS client.
AWS_TOUCHING = {"sandbox.py", "bedrock.py"}


def test_no_agent_module_imports_an_aws_client_except_the_two_that_must():
    for path in AGENT.rglob("*.py"):
        if path.name in AWS_TOUCHING:
            continue
        found = imports_of(path)
        assert not ({"boto3", "botocore", "moto"} & found), f"{path.name} imports an AWS client"


@pytest.mark.parametrize("name", sorted(AWS_TOUCHING))
def test_the_aws_touching_modules_import_the_sdk_only_inside_functions(name):
    path = next(AGENT.rglob(name))
    tree = ast.parse(path.read_text(encoding="utf-8"))
    top_level: set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            top_level |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            top_level.add(node.module.split(".")[0])
    assert not ({"boto3", "botocore", "moto"} & top_level), f"{name} imports an AWS client at module load"


def test_the_tools_only_read_the_modules_they_were_given():
    assert imports_of(AGENT / "tools.py") <= {
        "json",
        "collections",
        "typing",
        "pathtrace",
    }


# ---------- the sandbox ----------


def test_the_test_environment_has_credentials_so_the_agent_must_hide_them():
    assert credentials_visible()  # tests/conftest.py sets fake ones
    with pytest.raises(AgentHasCredentials):
        sandbox.ensure_no_aws_credentials()


def test_inside_the_sandbox_boto3_finds_no_credentials():
    before = {k: v for k, v in os.environ.items() if k.startswith("AWS_")}
    with without_aws_credentials():
        assert not credentials_visible()
        assert boto3.Session().get_credentials() is None
        assert not any(os.environ.get(k) for k in sandbox.CREDENTIAL_VARIABLES)
        assert os.environ["AWS_EC2_METADATA_DISABLED"] == "true"
    assert {k: v for k, v in os.environ.items() if k.startswith("AWS_")} == before
    assert boto3.Session().get_credentials() is not None  # and they are back


def test_the_environment_is_restored_even_when_the_block_raises():
    before = dict(os.environ)
    with pytest.raises(RuntimeError, match="boom"), without_aws_credentials():
        raise RuntimeError("boom")
    assert dict(os.environ) == before


def test_a_profile_or_a_web_identity_file_counts_as_a_credential_source(monkeypatch):
    for name, value in (("AWS_PROFILE", "default"), ("AWS_WEB_IDENTITY_TOKEN_FILE", "token-file")):
        monkeypatch.setenv(name, value)
        assert credentials_visible()
        with without_aws_credentials():
            assert os.environ.get(name) is None
        monkeypatch.delenv(name)
