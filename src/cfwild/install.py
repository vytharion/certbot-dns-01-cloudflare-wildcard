from __future__ import annotations

import re
from typing import Iterable

DNS_CLOUDFLARE_PLUGIN = "dns-cloudflare"
MIN_CERTBOT_VERSION = (1, 22, 0)

_PLUGIN_LINE = re.compile(r"^\*\s+([A-Za-z0-9._-]+)\s*$")
_VERSION_LINE = re.compile(r"^certbot\s+(\d+)\.(\d+)(?:\.(\d+))?")


class InstallError(RuntimeError):
    pass


def parse_plugin_names(certbot_plugins_output: str) -> list[str]:
    names: list[str] = []
    for raw_line in certbot_plugins_output.splitlines():
        match = _PLUGIN_LINE.match(raw_line.strip())
        if match is None:
            continue
        names.append(match.group(1))
    return names


def assert_dns_cloudflare_available(plugins: Iterable[str]) -> None:
    available = list(plugins)
    if DNS_CLOUDFLARE_PLUGIN in available:
        return
    raise InstallError(
        f"'{DNS_CLOUDFLARE_PLUGIN}' authenticator not found; "
        f"plugins reported: {sorted(available)}"
    )


def parse_certbot_version(certbot_version_output: str) -> tuple[int, int, int]:
    line = certbot_version_output.strip().splitlines()[0] if certbot_version_output.strip() else ""
    match = _VERSION_LINE.match(line)
    if match is None:
        raise InstallError(
            f"could not parse certbot version from output: {certbot_version_output!r}"
        )
    major = int(match.group(1))
    minor = int(match.group(2))
    patch = int(match.group(3)) if match.group(3) is not None else 0
    return major, minor, patch


def assert_certbot_version_at_least(
    actual: tuple[int, int, int],
    minimum: tuple[int, int, int] = MIN_CERTBOT_VERSION,
) -> None:
    if actual < minimum:
        actual_str = ".".join(str(part) for part in actual)
        minimum_str = ".".join(str(part) for part in minimum)
        raise InstallError(
            f"certbot {actual_str} is older than minimum {minimum_str}"
        )
