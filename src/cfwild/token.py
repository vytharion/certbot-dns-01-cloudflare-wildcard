from __future__ import annotations

import re
from typing import Iterable, Mapping, Sequence

DNS_EDIT_PERMISSION_NAME = "DNS Write"
ZONE_RESOURCE_PREFIX = "com.cloudflare.api.account.zone."
ACCOUNT_RESOURCE_PREFIX = "com.cloudflare.api.account."

TOKEN_REGEX = re.compile(r"^[A-Za-z0-9_-]{40}$")


class TokenSpecError(ValueError):
    pass


def validate_token_format(token: object) -> None:
    if not isinstance(token, str):
        raise TokenSpecError("token must be a string")
    if not TOKEN_REGEX.match(token):
        raise TokenSpecError(
            "token must be 40 characters of [A-Za-z0-9_-]"
        )


def _policy_grants_dns_edit(policy: Mapping[str, object]) -> bool:
    groups = policy.get("permission_groups") or []
    if not isinstance(groups, Sequence):
        return False
    for entry in groups:
        if isinstance(entry, Mapping) and entry.get("name") == DNS_EDIT_PERMISSION_NAME:
            return True
    return False


def _policy_zone_targets(policy: Mapping[str, object]) -> list[str]:
    resources = policy.get("resources") or {}
    if not isinstance(resources, Mapping):
        return []
    zones: list[str] = []
    for key in resources.keys():
        if not isinstance(key, str):
            continue
        if key.startswith(ZONE_RESOURCE_PREFIX):
            zones.append(key[len(ZONE_RESOURCE_PREFIX):])
    return zones


def _policy_is_account_wide(policy: Mapping[str, object]) -> bool:
    resources = policy.get("resources") or {}
    if not isinstance(resources, Mapping):
        return False
    for key in resources.keys():
        if not isinstance(key, str):
            continue
        if key.startswith(ZONE_RESOURCE_PREFIX):
            continue
        if key.startswith(ACCOUNT_RESOURCE_PREFIX):
            return True
    return False


def extract_dns_edit_zones(verify_response: Mapping[str, object]) -> list[str]:
    policies = verify_response.get("policies") or []
    if not isinstance(policies, Sequence):
        return []
    zones: list[str] = []
    for policy in policies:
        if not isinstance(policy, Mapping):
            continue
        if not _policy_grants_dns_edit(policy):
            continue
        zones.extend(_policy_zone_targets(policy))
    return zones


def has_only_dns_edit(
    verify_response: Mapping[str, object],
    allowed_zone_ids: Iterable[str],
) -> None:
    allowed = set(allowed_zone_ids)
    if not allowed:
        raise TokenSpecError("allowed_zone_ids must not be empty")

    policies = verify_response.get("policies") or []
    if not isinstance(policies, Sequence) or not policies:
        raise TokenSpecError("verify_response carries no policies")

    seen: set[str] = set()
    for policy in policies:
        if not isinstance(policy, Mapping):
            raise TokenSpecError("policy entry is not an object")
        _enforce_dns_edit_only(policy, allowed, seen)

    missing = allowed - seen
    if missing:
        raise TokenSpecError(
            f"token does not cover all required zones: {sorted(missing)}"
        )


def _enforce_dns_edit_only(
    policy: Mapping[str, object],
    allowed: set[str],
    seen: set[str],
) -> None:
    if _policy_is_account_wide(policy):
        raise TokenSpecError(
            "token grants account-wide scope; DNS-01 needs zone scope"
        )
    if not _policy_grants_dns_edit(policy):
        raise TokenSpecError(
            "policy lacks 'DNS Write'; least-privilege issuer needs DNS Write only"
        )
    zones = set(_policy_zone_targets(policy))
    rogue = zones - allowed
    if rogue:
        raise TokenSpecError(
            f"policy grants unexpected zones: {sorted(rogue)}"
        )
    seen.update(zones)
