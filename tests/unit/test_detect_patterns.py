"""The local EventBridge pattern matcher, checked against the operators in the AWS documentation."""

import pytest

from pathtrace.detect.patterns import MAX_OR_COMBINATIONS, matches, validate_pattern

EVENT = {
    "source": "aws.ec2",
    "detail-type": "AWS API Call via CloudTrail",
    "detail": {
        "eventName": "AuthorizeSecurityGroupIngress",
        "sourceIPAddress": "203.0.113.10",
        "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/dev-priya"},
        "requestParameters": {"ports": [22, 443], "groupId": "sg-1"},
        "count": 7,
        "flag": True,
    },
}


def hit(pattern: dict) -> bool:
    return matches(pattern, EVENT)


# ---------- exact values and structure ----------


def test_exact_value_matches_and_a_different_one_does_not():
    assert hit({"source": ["aws.ec2"]})
    assert not hit({"source": ["aws.s3"]})


def test_any_listed_value_may_match():
    assert hit({"detail": {"eventName": ["Other", "AuthorizeSecurityGroupIngress"]}})


def test_every_key_must_match():
    assert not hit({"source": ["aws.ec2"], "detail": {"eventName": ["Other"]}})


def test_a_missing_key_does_not_match():
    assert not hit({"detail": {"nothing": ["x"]}})


def test_an_array_in_the_event_matches_when_any_element_does():
    assert hit({"detail": {"requestParameters": {"ports": [443]}}})
    assert not hit({"detail": {"requestParameters": {"ports": [80]}}})


def test_numbers_match_by_value_and_booleans_are_not_numbers():
    assert hit({"detail": {"count": [7]}})
    assert hit({"detail": {"count": [7.0]}})
    assert not hit({"detail": {"count": [True]}})
    assert hit({"detail": {"flag": [True]}})
    assert not hit({"detail": {"flag": [1]}})


def test_a_nested_object_pattern_needs_an_object_in_the_event():
    assert not hit({"source": {"x": ["y"]}})


# ---------- operators ----------


def test_prefix_and_suffix():
    assert hit({"detail": {"eventName": [{"prefix": "Authorize"}]}})
    assert not hit({"detail": {"eventName": [{"prefix": "authorize"}]}})
    assert hit({"detail": {"eventName": [{"suffix": "Ingress"}]}})
    assert not hit({"detail": {"eventName": [{"suffix": "Egress"}]}})


def test_prefix_and_suffix_can_ignore_case():
    assert hit({"detail": {"eventName": [{"prefix": {"equals-ignore-case": "AUTHORIZE"}}]}})
    assert hit({"detail": {"eventName": [{"suffix": {"equals-ignore-case": "INGRESS"}}]}})


def test_equals_ignore_case():
    assert hit({"source": [{"equals-ignore-case": "AWS.EC2"}]})
    assert not hit({"source": [{"equals-ignore-case": "aws.s3"}]})


def test_wildcard():
    assert hit({"detail": {"userIdentity": {"arn": [{"wildcard": "arn:aws:iam::*:user/*"}]}}})
    assert not hit({"detail": {"userIdentity": {"arn": [{"wildcard": "arn:aws:iam::*:role/*"}]}}})


def test_wildcard_escapes_a_literal_star():
    event = {"detail": {"name": "a*b"}}
    assert matches({"detail": {"name": [{"wildcard": "a\\*b"}]}}, event)
    assert not matches({"detail": {"name": [{"wildcard": "a\\*b"}]}}, {"detail": {"name": "axb"}})


def test_numeric_comparisons():
    assert hit({"detail": {"count": [{"numeric": [">", 5, "<=", 7]}]}})
    assert not hit({"detail": {"count": [{"numeric": [">", 7]}]}})
    assert hit({"detail": {"count": [{"numeric": ["=", 7]}]}})


def test_numeric_ignores_strings_and_booleans():
    assert not hit({"detail": {"eventName": [{"numeric": [">", 0]}]}})
    assert not hit({"detail": {"flag": [{"numeric": ["=", 1]}]}})


def test_cidr():
    assert hit({"detail": {"sourceIPAddress": [{"cidr": "203.0.113.0/24"}]}})
    assert not hit({"detail": {"sourceIPAddress": [{"cidr": "198.51.100.0/24"}]}})
    assert hit({"detail": {"sourceIPAddress": [{"cidr": "0.0.0.0/0"}]}})


def test_cidr_does_not_match_a_service_name_or_the_other_ip_version():
    event = {"detail": {"sourceIPAddress": "ec2.amazonaws.com"}}
    assert not matches({"detail": {"sourceIPAddress": [{"cidr": "0.0.0.0/0"}]}}, event)
    assert not hit({"detail": {"sourceIPAddress": [{"cidr": "::/0"}]}})


def test_exists():
    assert hit({"detail": {"eventName": [{"exists": True}]}})
    assert not hit({"detail": {"eventName": [{"exists": False}]}})
    assert hit({"detail": {"errorCode": [{"exists": False}]}})
    assert not hit({"detail": {"errorCode": [{"exists": True}]}})


def test_anything_but_a_value_a_list_and_the_affix_forms():
    assert hit({"source": [{"anything-but": "aws.s3"}]})
    assert not hit({"source": [{"anything-but": "aws.ec2"}]})
    assert not hit({"source": [{"anything-but": ["aws.s3", "aws.ec2"]}]})
    assert hit({"source": [{"anything-but": {"prefix": "aws.s"}}]})
    assert not hit({"source": [{"anything-but": {"prefix": "aws."}}]})
    assert not hit({"source": [{"anything-but": {"suffix": ".ec2"}}]})
    assert not hit({"source": [{"anything-but": {"wildcard": "aws.*"}}]})
    assert not hit({"source": [{"anything-but": {"equals-ignore-case": "AWS.EC2"}}]})


def test_anything_but_does_not_match_a_missing_key():
    assert not hit({"detail": {"nothing": [{"anything-but": "x"}]}})


# ---------- $or ----------


def test_or_matches_when_one_branch_does():
    pattern = {"$or": [{"source": ["aws.s3"]}, {"detail": {"eventName": ["AuthorizeSecurityGroupIngress"]}}]}
    assert hit(pattern)


def test_or_fails_when_no_branch_matches():
    assert not hit({"$or": [{"source": ["aws.s3"]}, {"source": ["aws.iam"]}]})


def test_or_combines_with_other_keys():
    assert hit({"source": ["aws.ec2"], "$or": [{"detail-type": ["nope"]}, {"detail": {"count": [7]}}]})
    assert not hit({"source": ["aws.s3"], "$or": [{"detail": {"count": [7]}}]})


# ---------- validation ----------


def test_a_valid_pattern_passes():
    validate_pattern({"detail": {"eventName": [{"prefix": "x"}], "errorCode": [{"exists": False}]}})


@pytest.mark.parametrize(
    "bad",
    [
        {"detail": {"eventName": "NotAList"}},
        {"detail": {"eventName": [{"prefx": "x"}]}},
        {"detail": {"eventName": [{"prefix": 3}]}},
        {"detail": {"eventName": [{"exists": "yes"}]}},
        {"detail": {"count": [{"numeric": [">"]}]}},
        {"detail": {"count": [{"numeric": ["~", 3]}]}},
        {"detail": {"ip": [{"cidr": "not-a-network"}]}},
        {"detail": {"x": [{"anything-but": {"cidr": "10.0.0.0/8"}}]}},
        {"$or": []},
        {"$or": "x"},
        {"detail": []},
        {"detail": {"x": [["nested"]]}},
        {"detail": {"x": [{"prefix": "a", "suffix": "b"}]}},
    ],
)
def test_a_pattern_with_a_typo_is_refused_so_it_cannot_match_nothing_in_silence(bad):
    with pytest.raises(ValueError):
        validate_pattern(bad)


def test_too_many_or_combinations_are_refused_as_aws_does():
    branch = {"$or": [{"a": [str(n)]} for n in range(2)]}
    pattern = {"detail": {f"k{n}": branch for n in range(11)}}  # 2**11 combinations
    assert 2**11 > MAX_OR_COMBINATIONS
    with pytest.raises(ValueError, match="1000"):
        validate_pattern(pattern)
