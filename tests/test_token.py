import pytest

from cfwild.token import (
    TokenSpecError,
    extract_dns_edit_zones,
    has_only_dns_edit,
    validate_token_format,
)

ZONE_A = "a" * 32
ZONE_B = "b" * 32


def _dns_edit_policy(zone_id: str) -> dict:
    return {
        "permission_groups": [
            {"id": "4755a26eedb94da69e1066d98aa820be", "name": "DNS Write"}
        ],
        "resources": {f"com.cloudflare.api.account.zone.{zone_id}": "*"},
    }


def test_validate_token_format_accepts_canonical_shape():
    validate_token_format("a" * 40)


def test_validate_token_format_accepts_underscore_and_dash():
    validate_token_format("ab_CD-" + "0" * 34)


def test_validate_token_format_rejects_short_token():
    with pytest.raises(TokenSpecError):
        validate_token_format("a" * 39)


def test_validate_token_format_rejects_long_token():
    with pytest.raises(TokenSpecError):
        validate_token_format("a" * 41)


def test_validate_token_format_rejects_special_chars():
    with pytest.raises(TokenSpecError):
        validate_token_format("a" * 39 + "!")


def test_validate_token_format_rejects_non_string():
    with pytest.raises(TokenSpecError):
        validate_token_format(None)


def test_extract_dns_edit_zones_pulls_single_zone():
    response = {"policies": [_dns_edit_policy(ZONE_A)]}
    assert extract_dns_edit_zones(response) == [ZONE_A]


def test_extract_dns_edit_zones_combines_multiple_policies():
    response = {
        "policies": [_dns_edit_policy(ZONE_A), _dns_edit_policy(ZONE_B)]
    }
    assert sorted(extract_dns_edit_zones(response)) == sorted([ZONE_A, ZONE_B])


def test_extract_dns_edit_zones_ignores_non_dns_policies():
    response = {
        "policies": [
            {
                "permission_groups": [{"name": "Workers Scripts Write"}],
                "resources": {
                    f"com.cloudflare.api.account.zone.{ZONE_A}": "*"
                },
            }
        ]
    }
    assert extract_dns_edit_zones(response) == []


def test_extract_dns_edit_zones_handles_empty_payload():
    assert extract_dns_edit_zones({}) == []
    assert extract_dns_edit_zones({"policies": []}) == []


def test_has_only_dns_edit_accepts_exact_match():
    response = {"policies": [_dns_edit_policy(ZONE_A)]}
    has_only_dns_edit(response, [ZONE_A])


def test_has_only_dns_edit_accepts_multiple_zones():
    response = {
        "policies": [_dns_edit_policy(ZONE_A), _dns_edit_policy(ZONE_B)]
    }
    has_only_dns_edit(response, [ZONE_A, ZONE_B])


def test_has_only_dns_edit_rejects_account_wide_scope():
    response = {
        "policies": [
            {
                "permission_groups": [{"name": "DNS Write"}],
                "resources": {
                    "com.cloudflare.api.account.1234567890abcdef": "*"
                },
            }
        ]
    }
    with pytest.raises(TokenSpecError, match="account-wide"):
        has_only_dns_edit(response, [ZONE_A])


def test_has_only_dns_edit_rejects_extra_unexpected_zone():
    response = {
        "policies": [_dns_edit_policy(ZONE_A), _dns_edit_policy(ZONE_B)]
    }
    with pytest.raises(TokenSpecError, match="unexpected zones"):
        has_only_dns_edit(response, [ZONE_A])


def test_has_only_dns_edit_rejects_missing_required_zone():
    response = {"policies": [_dns_edit_policy(ZONE_A)]}
    with pytest.raises(TokenSpecError, match="does not cover"):
        has_only_dns_edit(response, [ZONE_A, ZONE_B])


def test_has_only_dns_edit_rejects_empty_allowed_set():
    response = {"policies": [_dns_edit_policy(ZONE_A)]}
    with pytest.raises(TokenSpecError, match="allowed_zone_ids"):
        has_only_dns_edit(response, [])


def test_has_only_dns_edit_rejects_empty_policy_list():
    with pytest.raises(TokenSpecError, match="no policies"):
        has_only_dns_edit({"policies": []}, [ZONE_A])


def test_has_only_dns_edit_rejects_non_dns_permission():
    response = {
        "policies": [
            {
                "permission_groups": [{"name": "Zone Settings Read"}],
                "resources": {
                    f"com.cloudflare.api.account.zone.{ZONE_A}": "*"
                },
            }
        ]
    }
    with pytest.raises(TokenSpecError, match="DNS Write"):
        has_only_dns_edit(response, [ZONE_A])
