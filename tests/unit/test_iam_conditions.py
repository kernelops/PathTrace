"""Condition operators, policy variables and three-valued logic (IAM User Guide, "Condition operators")."""

import pytest

from pathtrace.iam_eval.conditions import (
    RequestContext,
    Tri,
    arn_match,
    evaluate_condition,
    glob_match,
    substitute,
    tri_all,
    tri_any,
)

YES, NO, MAYBE = Tri.YES, Tri.NO, Tri.MAYBE


def ctx(**values):
    return RequestContext(
        {k.replace("__", ":").replace("_", "-") if False else k: v for k, v in values.items()}
    )


def run(block, **values):
    result, unresolved = evaluate_condition(block, RequestContext(values))
    return result, unresolved


# ---------- three-valued logic ----------


def test_tri_operators():
    assert (YES & MAYBE) is MAYBE
    assert (NO & MAYBE) is NO
    assert (YES | MAYBE) is YES
    assert (NO | MAYBE) is MAYBE
    assert ~YES is NO and ~NO is YES and ~MAYBE is MAYBE
    assert tri_all([]) is YES and tri_any([]) is NO
    assert tri_all([YES, MAYBE, YES]) is MAYBE
    assert tri_any([NO, MAYBE]) is MAYBE


def test_an_empty_condition_is_true():
    assert evaluate_condition(None, RequestContext({})) == (YES, [])
    assert evaluate_condition({}, RequestContext({})) == (YES, [])


# ---------- string operators ----------


@pytest.mark.parametrize(
    ("operator", "policy_value", "request_value", "expected"),
    [
        ("StringEquals", "abc", "abc", YES),
        ("StringEquals", "abc", "ABC", NO),  # case-sensitive
        ("StringEqualsIgnoreCase", "abc", "ABC", YES),
        ("StringNotEquals", "abc", "abd", YES),
        ("StringNotEquals", "abc", "abc", NO),
        ("StringNotEqualsIgnoreCase", "abc", "ABC", NO),
        ("StringLike", "ab*", "abcdef", YES),
        ("StringLike", "ab*", "xabc", NO),
        ("StringLike", "a?c", "abc", YES),
        ("StringLike", "a?c", "abbc", NO),
        ("StringNotLike", "ab*", "xyz", YES),
        ("StringNotLike", "ab*", "abc", NO),
        ("StringEquals", "a*c", "a*c", YES),  # StringEquals has no wildcards
        ("StringEquals", "a*c", "abc", NO),
    ],
)
def test_string_operators(operator, policy_value, request_value, expected):
    assert run({operator: {"k": policy_value}}, k=request_value)[0] is expected


def test_a_list_of_policy_values_is_an_or():
    assert run({"StringEquals": {"k": ["a", "b"]}}, k="b")[0] is YES
    assert run({"StringEquals": {"k": ["a", "b"]}}, k="c")[0] is NO


def test_a_negated_operator_with_a_list_must_match_none():
    assert run({"StringNotEquals": {"k": ["a", "b"]}}, k="c")[0] is YES
    assert run({"StringNotEquals": {"k": ["a", "b"]}}, k="b")[0] is NO


def test_several_keys_in_one_operator_are_an_and():
    block = {"StringEquals": {"a": "1", "b": "2"}}
    assert run(block, a="1", b="2")[0] is YES
    assert run(block, a="1", b="9")[0] is NO


def test_several_operators_are_an_and():
    block = {"StringEquals": {"a": "1"}, "Bool": {"b": "true"}}
    assert run(block, a="1", b=True)[0] is YES
    assert run(block, a="1", b=False)[0] is NO


# ---------- ARN operators ----------


@pytest.mark.parametrize(
    ("pattern", "arn", "expected"),
    [
        ("arn:aws:s3:::bucket/*", "arn:aws:s3:::bucket/key", True),
        ("arn:aws:s3:::bucket/*", "arn:aws:s3:::other/key", False),
        ("arn:aws:iam::*:role/pathtrace/*", "arn:aws:iam::111122223333:role/pathtrace/web", True),
        ("arn:aws:iam::*:role/pathtrace/*", "arn:aws:iam::111122223333:role/other/web", False),
        ("arn:aws:sns:*:111122223333:topic", "arn:aws:sns:us-east-1:111122223333:topic", True),
        ("arn:aws:sns:*:111122223333:topic", "arn:aws:sns:us-east-1:999988887777:topic", False),
        ("arn:aws:s3:::b", "not-an-arn", False),
    ],
)
def test_arn_match(pattern, arn, expected):
    assert arn_match(pattern, arn) is expected


def test_arn_like_and_not_like():
    assert run({"ArnLike": {"k": "arn:aws:sns:*:1:t"}}, k="arn:aws:sns:us-east-1:1:t")[0] is YES
    assert run({"ArnNotLike": {"k": "arn:aws:sns:*:1:t"}}, k="arn:aws:sns:us-east-1:1:t")[0] is NO
    assert run({"ArnEquals": {"k": "arn:aws:sns:us-east-1:1:t"}}, k="arn:aws:sns:us-east-1:1:t")[0] is YES


# ---------- IP addresses ----------


@pytest.mark.parametrize(
    ("policy_value", "source", "expected"),
    [
        ("203.0.113.0/24", "203.0.113.50", YES),
        ("203.0.113.0/24", "198.51.100.1", NO),
        ("203.0.113.5", "203.0.113.5", YES),  # a bare address is a /32
        ("203.0.113.0/24", "203.0.113.0/25", YES),  # a request range inside the policy range
        ("203.0.113.0/25", "203.0.113.0/24", MAYBE),  # a request range that only partly overlaps
        ("2001:db8::/32", "2001:db8::1", YES),
        ("203.0.113.0/24", "2001:db8::1", NO),  # IPv4 policy, IPv6 request
        ("0.0.0.0/0", "198.51.100.9", YES),
    ],
)
def test_ip_address(policy_value, source, expected):
    assert run({"IpAddress": {"aws:SourceIp": policy_value}}, **{"aws:SourceIp": source})[0] is expected


def test_not_ip_address_inverts():
    assert (
        run({"NotIpAddress": {"aws:SourceIp": "203.0.113.0/24"}}, **{"aws:SourceIp": "198.51.100.1"})[0]
        is YES
    )
    assert (
        run({"NotIpAddress": {"aws:SourceIp": "203.0.113.0/24"}}, **{"aws:SourceIp": "203.0.113.1"})[0] is NO
    )


def test_a_malformed_address_is_not_guessed():
    assert run({"IpAddress": {"aws:SourceIp": "not-an-ip"}}, **{"aws:SourceIp": "203.0.113.1"})[0] is MAYBE


# ---------- Bool and Null ----------


@pytest.mark.parametrize(
    ("policy_value", "request_value", "expected"),
    [("true", True, YES), ("false", True, NO), ("TRUE", True, YES), ("false", False, YES)],
)
def test_bool(policy_value, request_value, expected):
    assert (
        run({"Bool": {"aws:SecureTransport": policy_value}}, **{"aws:SecureTransport": request_value})[0]
        is expected
    )


def test_null_checks_whether_a_key_exists():
    assert run({"Null": {"k": "true"}}, k=None)[0] is YES  # known to be absent
    assert run({"Null": {"k": "false"}}, k="x")[0] is YES
    assert run({"Null": {"k": "true"}}, k="x")[0] is NO
    assert run({"Null": {"k": "false"}}, k=None)[0] is NO


# ---------- missing keys: AWS rules ----------


def test_a_positive_operator_on_an_absent_key_is_false():
    assert run({"StringEquals": {"k": "a"}}, k=None)[0] is NO


def test_a_negated_operator_on_an_absent_key_is_true():
    assert run({"StringNotEquals": {"k": "a"}}, k=None)[0] is YES
    assert run({"NotIpAddress": {"k": "10.0.0.0/8"}}, k=None)[0] is YES


def test_if_exists_is_true_when_the_key_is_absent():
    assert run({"StringEqualsIfExists": {"k": "a"}}, k=None)[0] is YES
    assert run({"StringEqualsIfExists": {"k": "a"}}, k="b")[0] is NO
    assert run({"StringEqualsIfExists": {"k": "a"}}, k="a")[0] is YES


def test_a_key_nobody_mentioned_is_unknown_not_absent():
    result, unresolved = run({"StringEquals": {"aws:RequestedRegion": "us-east-1"}})
    assert result is MAYBE
    assert unresolved == ["aws:RequestedRegion"]


def test_key_names_are_not_case_sensitive():
    assert run({"StringEquals": {"AWS:USERNAME": "amy"}}, **{"aws:username": "amy"})[0] is YES


def test_absent_prefixes_make_missing_tags_known():
    context = RequestContext({}, absent_prefixes=("aws:principaltag/",))
    assert evaluate_condition({"StringEquals": {"aws:PrincipalTag/team": "x"}}, context)[0] is NO
    assert evaluate_condition({"Null": {"aws:PrincipalTag/team": "true"}}, context)[0] is YES


# ---------- unsupported things are MAYBE, never YES ----------


@pytest.mark.parametrize(
    "operator",
    [
        "NumericLessThan",
        "DateGreaterThan",
        "BinaryEquals",
        "ForAnyValue:StringEquals",
        "ForAllValues:StringLike",
        "Made-Up",
    ],
)
def test_unsupported_operators_are_unresolved(operator):
    result, unresolved = run({operator: {"k": "1"}}, k="1")
    assert result is MAYBE
    assert unresolved == [f"operator {operator}"]


def test_a_multi_valued_key_is_unresolved():
    result, unresolved = run({"StringEquals": {"aws:TagKeys": "a"}}, **{"aws:TagKeys": ["a", "b"]})
    assert result is MAYBE and unresolved == ["aws:TagKeys"]


def test_maybe_does_not_hide_a_definite_no():
    block = {"StringEquals": {"a": "1"}, "NumericLessThan": {"b": "1"}}
    assert run(block, a="2", b="1")[0] is NO  # one definite NO decides it


# ---------- policy variables ----------


def test_substitute_username_and_principal_tag():
    context = RequestContext({"aws:username": "amy", "aws:PrincipalTag/team": "blue"})
    assert substitute("home/${aws:username}/*", context) == ("home/amy/*", YES)
    assert substitute("t-${aws:PrincipalTag/team}", context) == ("t-blue", YES)


def test_substitute_literal_escapes():
    context = RequestContext({})
    assert substitute("a${*}b${?}c${$}d", context) == ("a*b?c$d", YES)


def test_substitute_other_variables_are_unresolved():
    assert substitute("${aws:SourceIp}", RequestContext({"aws:SourceIp": "1.2.3.4"})) == (None, MAYBE)


def test_substitute_an_absent_value_matches_nothing():
    assert substitute("${aws:username}", RequestContext({"aws:username": None})) == (None, NO)


def test_a_variable_in_a_condition_value():
    block = {"StringEquals": {"s3:prefix": "home/${aws:username}"}}
    assert run(block, **{"s3:prefix": "home/amy", "aws:username": "amy"})[0] is YES
    assert run(block, **{"s3:prefix": "home/bob", "aws:username": "amy"})[0] is NO


def test_glob_match_is_whole_string_and_literal_for_other_characters():
    assert glob_match("a.c", "a.c") and not glob_match("a.c", "abc")
    assert glob_match("a[1]*", "a[1]xyz")
    assert not glob_match("abc", "abcd")
    assert glob_match("A*", "abc", ignore_case=True)
