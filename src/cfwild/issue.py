from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

STAGING_ACME_SERVER = "https://acme-staging-v02.api.letsencrypt.org/directory"
PRODUCTION_ACME_SERVER = "https://acme-v02.api.letsencrypt.org/directory"

DEFAULT_PROPAGATION_SECONDS = 60
MIN_PROPAGATION_SECONDS = 10

_DOMAIN_LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")
_CERT_PATH_LINE = re.compile(r"Certificate is saved at:\s*(.+)$")
_KEY_PATH_LINE = re.compile(r"Key is saved at:\s*(.+)$")
_EXPIRY_LINE = re.compile(r"This certificate expires on\s+(\d{4}-\d{2}-\d{2})")


class IssueError(ValueError):
    pass


@dataclass(frozen=True)
class CertbotIssueRequest:
    apex_domain: str
    credentials_path: Path
    contact_email: str
    server: str = STAGING_ACME_SERVER
    propagation_seconds: int = DEFAULT_PROPAGATION_SECONDS
    dry_run: bool = False
    extra_sans: Sequence[str] = field(default_factory=tuple)


@dataclass(frozen=True)
class IssuanceResult:
    fullchain_path: Path
    privkey_path: Path
    expires_on: str


def normalize_wildcard_domains(apex: str) -> list[str]:
    _validate_apex_domain(apex)
    return [apex, f"*.{apex}"]


def build_certbot_command(request: CertbotIssueRequest) -> list[str]:
    _validate_apex_domain(request.apex_domain)
    _validate_email(request.contact_email)
    _validate_propagation(request.propagation_seconds)
    _validate_server_url(request.server)
    _validate_extra_sans(request.apex_domain, request.extra_sans)

    domains = _all_domains(request)
    command = [
        "certbot",
        "certonly",
        "--non-interactive",
        "--agree-tos",
        "--email",
        request.contact_email,
        "--server",
        request.server,
        "--authenticator",
        "dns-cloudflare",
        "--dns-cloudflare-credentials",
        str(request.credentials_path),
        "--dns-cloudflare-propagation-seconds",
        str(request.propagation_seconds),
        "--preferred-challenges",
        "dns-01",
    ]
    for domain in domains:
        command.extend(["-d", domain])
    if request.dry_run:
        command.append("--dry-run")
    return command


def parse_issuance_output(certbot_stdout: str) -> IssuanceResult:
    fullchain = _scan_unique(certbot_stdout, _CERT_PATH_LINE, "Certificate is saved at")
    privkey = _scan_unique(certbot_stdout, _KEY_PATH_LINE, "Key is saved at")
    expiry = _scan_unique(certbot_stdout, _EXPIRY_LINE, "This certificate expires on")
    return IssuanceResult(
        fullchain_path=Path(fullchain),
        privkey_path=Path(privkey),
        expires_on=expiry,
    )


def assert_issuance_covers_wildcard(result: IssuanceResult, apex_domain: str) -> None:
    _validate_apex_domain(apex_domain)
    name = result.fullchain_path.parent.name
    if name != apex_domain:
        raise IssueError(
            f"fullchain path lives under '{name}', expected '{apex_domain}'"
        )
    if result.fullchain_path.name != "fullchain.pem":
        raise IssueError(
            f"expected fullchain.pem, got '{result.fullchain_path.name}'"
        )
    if result.privkey_path.name != "privkey.pem":
        raise IssueError(
            f"expected privkey.pem, got '{result.privkey_path.name}'"
        )


def _all_domains(request: CertbotIssueRequest) -> list[str]:
    base = normalize_wildcard_domains(request.apex_domain)
    if not request.extra_sans:
        return base
    return [*base, *request.extra_sans]


def _validate_apex_domain(apex: object) -> None:
    if not isinstance(apex, str) or not apex:
        raise IssueError("apex_domain must be a non-empty string")
    if apex.startswith("*."):
        raise IssueError("apex_domain must not itself be a wildcard")
    labels = apex.split(".")
    if len(labels) < 2:
        raise IssueError(f"apex_domain must have at least 2 labels: {apex!r}")
    for label in labels:
        if not _DOMAIN_LABEL.match(label):
            raise IssueError(f"invalid DNS label in apex_domain: {label!r}")


def _validate_email(email: object) -> None:
    if not isinstance(email, str) or "@" not in email:
        raise IssueError(f"contact_email must be a real address, got {email!r}")
    local, _, host = email.partition("@")
    if not local or "." not in host:
        raise IssueError(f"contact_email looks malformed: {email!r}")


def _validate_propagation(seconds: object) -> None:
    if not isinstance(seconds, int) or isinstance(seconds, bool):
        raise IssueError("propagation_seconds must be an int")
    if seconds < MIN_PROPAGATION_SECONDS:
        raise IssueError(
            f"propagation_seconds={seconds} is below safe minimum {MIN_PROPAGATION_SECONDS}"
        )


def _validate_server_url(server: object) -> None:
    if not isinstance(server, str) or not server.startswith("https://"):
        raise IssueError(f"server must be an https:// URL, got {server!r}")


def _validate_extra_sans(apex: str, sans: Sequence[str]) -> None:
    if not isinstance(sans, Sequence) or isinstance(sans, (str, bytes)):
        raise IssueError("extra_sans must be a sequence of domain strings")
    for san in sans:
        _validate_san_entry(apex, san)


def _validate_san_entry(apex: str, san: object) -> None:
    if not isinstance(san, str) or not san:
        raise IssueError(f"extra SAN must be a non-empty string, got {san!r}")
    candidate = san[2:] if san.startswith("*.") else san
    _validate_apex_domain(candidate)
    if not (candidate == apex or candidate.endswith("." + apex)):
        raise IssueError(
            f"extra SAN {san!r} is not within apex zone {apex!r}"
        )


def _scan_unique(text: str, pattern: re.Pattern[str], label: str) -> str:
    for raw_line in text.splitlines():
        match = pattern.search(raw_line.strip())
        if match is not None:
            return match.group(1).strip()
    raise IssueError(f"certbot output missing '{label}' line")
