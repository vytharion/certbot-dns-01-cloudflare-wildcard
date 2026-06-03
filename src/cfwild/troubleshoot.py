from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

DIAGNOSIS_MISSING_TXT = "missing-txt-record"
DIAGNOSIS_TOKEN_REJECTED = "token-rejected"
DIAGNOSIS_PROPAGATION_TIMEOUT = "propagation-timeout"
DIAGNOSIS_RATE_LIMITED = "rate-limited"
DIAGNOSIS_UNKNOWN = "unknown-failure"

DRY_RUN_EXIT_OK = 0
DEFAULT_CERTBOT_PATH = Path("/usr/bin/certbot")

_LINEAGE_NAME = re.compile(r"^[A-Za-z0-9_.-]+$")
_MISSING_TXT_PATTERNS = (
    re.compile(r"DNS problem:\s*NXDOMAIN looking up TXT", re.IGNORECASE),
    re.compile(r"No TXT record found", re.IGNORECASE),
    re.compile(r"Incorrect TXT record", re.IGNORECASE),
)
_PROPAGATION_PATTERNS = (
    re.compile(r"DNS problem:\s*SERVFAIL", re.IGNORECASE),
    re.compile(r"has(?:n't| not) propagated", re.IGNORECASE),
    re.compile(r"self-check failed", re.IGNORECASE),
)
_TOKEN_PATTERNS = (
    re.compile(r"Invalid (?:Cloudflare )?API Token", re.IGNORECASE),
    re.compile(r"HTTP 40[13]\b", re.IGNORECASE),
    re.compile(r"Error finding zone", re.IGNORECASE),
    re.compile(r"Unable to determine zone_id", re.IGNORECASE),
    re.compile(r"Authentication error", re.IGNORECASE),
)
_RATE_LIMIT_PATTERNS = (
    re.compile(r"rateLimited", re.IGNORECASE),
    re.compile(r"too many certificates", re.IGNORECASE),
)


class DryRunError(ValueError):
    pass


@dataclass(frozen=True)
class DryRunRequest:
    lineage_name: str
    certbot_path: Path = DEFAULT_CERTBOT_PATH
    config_dir: Path | None = None
    logs_dir: Path | None = None


@dataclass(frozen=True)
class DryRunDiagnosis:
    code: str
    summary: str
    remediation: str


@dataclass(frozen=True)
class DryRunResult:
    succeeded: bool
    exit_code: int
    lineage_name: str
    diagnoses: tuple[DryRunDiagnosis, ...] = field(default_factory=tuple)


def build_dry_run_command(request: DryRunRequest) -> list[str]:
    _validate_lineage_name(request.lineage_name)
    _validate_absolute_path_value(request.certbot_path, "certbot_path")
    if request.config_dir is not None:
        _validate_absolute_path_value(request.config_dir, "config_dir")
    if request.logs_dir is not None:
        _validate_absolute_path_value(request.logs_dir, "logs_dir")

    command = [
        str(request.certbot_path),
        "renew",
        "--cert-name",
        request.lineage_name,
        "--dry-run",
        "--non-interactive",
    ]
    if request.config_dir is not None:
        command.extend(["--config-dir", str(request.config_dir)])
    if request.logs_dir is not None:
        command.extend(["--logs-dir", str(request.logs_dir)])
    return command


def classify_dry_run_failure(stdout: str, stderr: str) -> tuple[DryRunDiagnosis, ...]:
    _validate_text(stdout, label="stdout")
    _validate_text(stderr, label="stderr")
    combined = f"{stdout}\n{stderr}"
    findings: list[DryRunDiagnosis] = []
    if _any_match(_TOKEN_PATTERNS, combined):
        findings.append(_token_diagnosis())
    if _any_match(_MISSING_TXT_PATTERNS, combined):
        findings.append(_missing_txt_diagnosis())
    if _any_match(_PROPAGATION_PATTERNS, combined):
        findings.append(_propagation_diagnosis())
    if _any_match(_RATE_LIMIT_PATTERNS, combined):
        findings.append(_rate_limit_diagnosis())
    return tuple(findings)


def summarize_dry_run(
    exit_code: int,
    stdout: str,
    stderr: str,
    lineage_name: str,
) -> DryRunResult:
    _validate_exit_code(exit_code)
    _validate_lineage_name(lineage_name)
    if exit_code == DRY_RUN_EXIT_OK:
        return DryRunResult(
            succeeded=True,
            exit_code=exit_code,
            lineage_name=lineage_name,
        )
    diagnoses = classify_dry_run_failure(stdout, stderr)
    if not diagnoses:
        diagnoses = (_unknown_diagnosis(),)
    return DryRunResult(
        succeeded=False,
        exit_code=exit_code,
        lineage_name=lineage_name,
        diagnoses=diagnoses,
    )


def format_diagnosis_report(result: DryRunResult) -> str:
    if not isinstance(result, DryRunResult):
        raise DryRunError("result must be a DryRunResult")
    if result.succeeded:
        return f"Dry-run for {result.lineage_name} succeeded.\n"
    lines = [
        (
            f"Dry-run for {result.lineage_name} FAILED with exit code "
            f"{result.exit_code}."
        )
    ]
    for finding in result.diagnoses:
        lines.append(f"- [{finding.code}] {finding.summary}")
        lines.append(f"  fix: {finding.remediation}")
    return "\n".join(lines) + "\n"


def _token_diagnosis() -> DryRunDiagnosis:
    return DryRunDiagnosis(
        code=DIAGNOSIS_TOKEN_REJECTED,
        summary="Cloudflare API rejected the token used by certbot",
        remediation=(
            "Reissue a token scoped to Zone.DNS:Edit + Zone.Zone:Read on the "
            "target zones, then rewrite the credentials .ini file."
        ),
    )


def _missing_txt_diagnosis() -> DryRunDiagnosis:
    return DryRunDiagnosis(
        code=DIAGNOSIS_MISSING_TXT,
        summary="ACME validator could not find the _acme-challenge TXT record",
        remediation=(
            "Run 'dig +short TXT _acme-challenge.<apex> @1.1.1.1' against the "
            "authoritative nameservers; if empty, the token lacks "
            "Zone.DNS:Edit on that zone."
        ),
    )


def _propagation_diagnosis() -> DryRunDiagnosis:
    return DryRunDiagnosis(
        code=DIAGNOSIS_PROPAGATION_TIMEOUT,
        summary="DNS records have not propagated within the configured window",
        remediation=(
            "Raise --dns-cloudflare-propagation-seconds (try 120s), or shorten "
            "the SOA TTL on the zone before the next attempt."
        ),
    )


def _rate_limit_diagnosis() -> DryRunDiagnosis:
    return DryRunDiagnosis(
        code=DIAGNOSIS_RATE_LIMITED,
        summary="ACME server reported a rate-limit on this account or zone",
        remediation=(
            "Keep using the staging endpoint until the dry-run is green; "
            "production limits are 5 duplicate certs per week per hostname."
        ),
    )


def _unknown_diagnosis() -> DryRunDiagnosis:
    return DryRunDiagnosis(
        code=DIAGNOSIS_UNKNOWN,
        summary="certbot exited non-zero and no known DNS-01 pattern matched",
        remediation=(
            "Read the full certbot log under /var/log/letsencrypt/letsencrypt.log "
            "for the underlying error."
        ),
    )


def _any_match(patterns: tuple[re.Pattern[str], ...], text: str) -> bool:
    return any(p.search(text) for p in patterns)


def _validate_lineage_name(value: object) -> None:
    if not isinstance(value, str) or not value:
        raise DryRunError("lineage_name must be a non-empty string")
    if not _LINEAGE_NAME.match(value):
        raise DryRunError(f"lineage_name contains illegal characters: {value!r}")


def _validate_text(value: object, label: str) -> None:
    if not isinstance(value, str):
        raise DryRunError(f"{label} must be a str, got {type(value).__name__}")


def _validate_exit_code(value: object) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise DryRunError("exit_code must be an int")
    if value < 0:
        raise DryRunError(f"exit_code must be non-negative: {value}")


def _validate_absolute_path_value(value: object, label: str) -> None:
    if not isinstance(value, Path):
        raise DryRunError(
            f"{label} must be a pathlib.Path, got {type(value).__name__}"
        )
    if not value.is_absolute():
        raise DryRunError(f"{label} must be absolute, got {value}")
    text = str(value)
    if any(ch in text for ch in ("\n", "\r", ";", "`")):
        raise DryRunError(f"{label} contains illegal characters: {value}")
