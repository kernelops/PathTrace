"""Data classification: tags, a regex sample of the data, and the defaults."""

import pytest

from pathtrace.graph.sensitivity import WEIGHT, classify, classify_sample, from_tag, luhn_valid

VISA = "4111 1111 1111 1111"  # a well-known test number that passes the Luhn check


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("pii", "pii"),
        ("PII", "pii"),
        ("sensitive", "pii"),
        ("restricted", "pii"),
        ("confidential", "internal"),
        ("internal", "internal"),
        ("private", "internal"),
        ("public", "public"),
        ("  Public ", "public"),
        ("whatever", None),
        ("", None),
    ],
)
def test_tag_values(value, expected):
    assert from_tag([{"Key": "data-classification", "Value": value}]) == expected


def test_tags_can_be_a_dict_or_a_list_and_other_keys_are_ignored():
    assert from_tag({"data-classification": "pii"}) == "pii"
    assert from_tag([{"Key": "classification", "Value": "pii"}]) is None
    assert from_tag(None) is None


def test_luhn():
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("4111111111111112")


@pytest.mark.parametrize(
    ("sample", "expected"),
    [
        (f"name,card\nAnna,{VISA}", "pii"),
        ("ssn 123-45-6789", "pii"),
        ("a@x.com, b@y.org, c@z.net", "pii"),
        ("a@x.com, a@x.com, a@x.com", None),  # one address repeated is not a customer list
        ("card 4111 1111 1111 1112", None),  # fails the Luhn check, so it is just digits
        ("order 1234567890123 shipped", None),
        ("", None),
        (None, None),
        (["harmless", f"row {VISA}"], "pii"),
    ],
)
def test_regex_sampler(sample, expected):
    assert classify_sample(sample) == expected


def test_a_tag_beats_a_sample_and_a_sample_beats_the_default():
    assert (
        classify({"TagSet": [{"Key": "data-classification", "Value": "public"}], "Sample": VISA}) == "public"
    )
    assert classify({"Sample": VISA}, default="internal") == "pii"
    assert classify({}, default="internal") == "internal"
    assert classify({}) is None


def test_weights_follow_the_plan():
    assert WEIGHT == {"pii": 1.0, "internal": 0.6, "public": 0.3}
