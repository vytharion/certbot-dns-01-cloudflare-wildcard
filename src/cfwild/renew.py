from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

DEFAULT_ON_CALENDAR = "*-*-* 00,12:00:00"
DEFAULT_RANDOMIZED_DELAY_SEC = 43200  # 12h jitter, matches certbot.eff.org guidance
DEFAULT_NGINX_RELOAD_COMMAND = "systemctl reload nginx"
DEFAULT_RENEWAL_THRESHOLD_DAYS = 30
DEFAULT_LINEAGE_ROOT = Path("/etc/letsencrypt/live")
DEFAULT_HOOK_DIR = Path("/etc/letsencrypt/renewal-hooks/deploy")

RENEWED_LINEAGE_ENV_VAR = "RENEWED_LINEAGE"
DEPLOY_HOOK_SHEBANG = "#!/bin/sh"
DEPLOY_HOOK_MODE = 0o750

_UNIT_NAME = re.compile(r"^[A-Za-z0-9_.@-]+\.(service|timer)$")
_ON_CALENDAR = re.compile(r"^[A-Za-z*0-9 .\-,:/]+$")
_DOMAIN_LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")
_TIMER_LIST_LINE = re.compile(
    r"^(?P<next>\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+\S+\s+\S+\s+\S+\s+(?P<unit>\S+\.timer)\b"
)
_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class RenewalConfigError(ValueError):
    pass


@dataclass(frozen=True)
class SystemdRenewService:
    description: str
    certbot_path: Path
    environment_file: Path | None = None
    nice: int = 10


@dataclass(frozen=True)
class SystemdRenewTimer:
    description: str
    service_unit: str
    on_calendar: str = DEFAULT_ON_CALENDAR
    randomized_delay_sec: int = DEFAULT_RANDOMIZED_DELAY_SEC
    persistent: bool = True


@dataclass(frozen=True)
class NginxDeployHook:
    apex_domain: str
    reload_command: str = DEFAULT_NGINX_RELOAD_COMMAND
    lineage_root: Path = DEFAULT_LINEAGE_ROOT


@dataclass(frozen=True)
class TimerStatus:
    next_fire: str
    unit: str


def render_renew_service(spec: SystemdRenewService) -> str:
    _validate_service(spec)
    env_line = _render_environment_file(spec.environment_file)
    exec_line = f"ExecStart={spec.certbot_path} renew --quiet --agree-tos"
    return (
        "[Unit]\n"
        f"Description={spec.description}\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"{exec_line}\n"
        f"Nice={spec.nice}\n"
        f"{env_line}"
        "PrivateTmp=true\n"
        "ProtectSystem=full\n"
        "ProtectHome=true\n"
        "NoNewPrivileges=true\n"
    )


def render_renew_timer(spec: SystemdRenewTimer) -> str:
    _validate_timer(spec)
    persistent_value = "true" if spec.persistent else "false"
    return (
        "[Unit]\n"
        f"Description={spec.description}\n"
        "\n"
        "[Timer]\n"
        f"OnCalendar={spec.on_calendar}\n"
        f"RandomizedDelaySec={spec.randomized_delay_sec}\n"
        f"Persistent={persistent_value}\n"
        f"Unit={spec.service_unit}\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )


def render_deploy_hook(spec: NginxDeployHook) -> str:
    _validate_hook(spec)
    expected_dir = spec.lineage_root / spec.apex_domain
    return (
        f"{DEPLOY_HOOK_SHEBANG}\n"
        "set -eu\n"
        "\n"
        f'if [ -z "${{{RENEWED_LINEAGE_ENV_VAR}:-}}" ]; then\n'
        '    echo "cfwild deploy hook invoked without '
        f'{RENEWED_LINEAGE_ENV_VAR}; nothing to do" >&2\n'
        "    exit 0\n"
        "fi\n"
        "\n"
        f'EXPECTED_LINEAGE="{expected_dir}"\n'
        f'if [ "${RENEWED_LINEAGE_ENV_VAR}" != "$EXPECTED_LINEAGE" ]; then\n'
        "    exit 0\n"
        "fi\n"
        "\n"
        f"{spec.reload_command}\n"
    )


def deploy_hook_install_path(spec: NginxDeployHook, hook_dir: Path = DEFAULT_HOOK_DIR) -> Path:
    _validate_apex_domain(spec.apex_domain)
    _validate_absolute_dir(hook_dir, label="hook_dir")
    return hook_dir / f"{spec.apex_domain}.sh"


def is_renewal_due(
    expires_on: str,
    today: date,
    threshold_days: int = DEFAULT_RENEWAL_THRESHOLD_DAYS,
) -> bool:
    _validate_iso_date(expires_on)
    _validate_today(today)
    _validate_threshold(threshold_days)
    expiry = date.fromisoformat(expires_on)
    days_remaining = (expiry - _coerce_date(today)).days
    return days_remaining <= threshold_days


def parse_list_timers(systemctl_output: str, unit: str) -> TimerStatus:
    _validate_unit_name(unit, suffix=".timer")
    for raw_line in systemctl_output.splitlines():
        match = _TIMER_LIST_LINE.match(raw_line)
        if match is None:
            continue
        if match.group("unit") == unit:
            return TimerStatus(next_fire=match.group("next").strip(), unit=unit)
    raise RenewalConfigError(
        f"systemctl list-timers output did not include unit {unit!r}"
    )


def _render_environment_file(env_file: Path | None) -> str:
    if env_file is None:
        return ""
    return f"EnvironmentFile={env_file}\n"


def _validate_service(spec: SystemdRenewService) -> None:
    _require_non_empty_string(spec.description, label="description")
    _validate_absolute_executable(spec.certbot_path, label="certbot_path")
    if spec.environment_file is not None:
        _validate_absolute_file(spec.environment_file, label="environment_file")
    _validate_nice(spec.nice)


def _validate_timer(spec: SystemdRenewTimer) -> None:
    _require_non_empty_string(spec.description, label="description")
    _validate_unit_name(spec.service_unit, suffix=".service")
    _validate_on_calendar(spec.on_calendar)
    _validate_delay(spec.randomized_delay_sec)
    if not isinstance(spec.persistent, bool):
        raise RenewalConfigError("persistent must be a bool")


def _validate_hook(spec: NginxDeployHook) -> None:
    _validate_apex_domain(spec.apex_domain)
    _validate_reload_command(spec.reload_command)
    _validate_absolute_dir(spec.lineage_root, label="lineage_root")


def _validate_unit_name(value: object, suffix: str) -> None:
    if not isinstance(value, str) or not value:
        raise RenewalConfigError(f"unit name must be a non-empty string, got {value!r}")
    if not _UNIT_NAME.match(value):
        raise RenewalConfigError(f"unit name has illegal characters: {value!r}")
    if not value.endswith(suffix):
        raise RenewalConfigError(f"unit name must end in {suffix}: {value!r}")


def _validate_on_calendar(value: object) -> None:
    if not isinstance(value, str) or not value.strip():
        raise RenewalConfigError("on_calendar must be a non-empty string")
    if not _ON_CALENDAR.match(value):
        raise RenewalConfigError(f"on_calendar contains illegal characters: {value!r}")


def _validate_delay(value: object) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise RenewalConfigError("randomized_delay_sec must be an int")
    if value < 0:
        raise RenewalConfigError(
            f"randomized_delay_sec must be non-negative: {value}"
        )


def _validate_nice(value: object) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise RenewalConfigError("nice must be an int")
    if not -20 <= value <= 19:
        raise RenewalConfigError(f"nice must be in [-20, 19], got {value}")


def _validate_reload_command(value: object) -> None:
    if not isinstance(value, str) or not value.strip():
        raise RenewalConfigError("reload_command must be a non-empty string")
    for forbidden in ("\n", "\r", "`", "$("):
        if forbidden in value:
            raise RenewalConfigError(
                f"reload_command contains illegal characters: {value!r}"
            )


def _validate_absolute_executable(value: object, label: str) -> None:
    _validate_absolute_path_value(value, label)


def _validate_absolute_file(value: object, label: str) -> None:
    _validate_absolute_path_value(value, label)


def _validate_absolute_dir(value: object, label: str) -> None:
    _validate_absolute_path_value(value, label)


def _validate_absolute_path_value(value: object, label: str) -> None:
    if not isinstance(value, Path):
        raise RenewalConfigError(f"{label} must be a pathlib.Path, got {type(value).__name__}")
    if not value.is_absolute():
        raise RenewalConfigError(f"{label} must be absolute, got {value}")
    text = str(value)
    if any(ch in text for ch in ("\n", "\r", ";", "`")):
        raise RenewalConfigError(f"{label} contains illegal characters: {value}")


def _validate_apex_domain(apex: object) -> None:
    if not isinstance(apex, str) or not apex:
        raise RenewalConfigError("apex_domain must be a non-empty string")
    if apex.startswith("*."):
        raise RenewalConfigError("apex_domain must not be a wildcard literal")
    labels = apex.split(".")
    if len(labels) < 2:
        raise RenewalConfigError(f"apex_domain must have at least 2 labels: {apex!r}")
    for label in labels:
        if not _DOMAIN_LABEL.match(label):
            raise RenewalConfigError(f"invalid DNS label in apex_domain: {label!r}")


def _validate_iso_date(value: object) -> None:
    if not isinstance(value, str) or not _ISO_DATE.match(value):
        raise RenewalConfigError(
            f"expires_on must be YYYY-MM-DD, got {value!r}"
        )


def _validate_today(value: object) -> None:
    if not isinstance(value, date):
        raise RenewalConfigError(f"today must be a date, got {type(value).__name__}")


def _validate_threshold(value: object) -> None:
    if not isinstance(value, int) or isinstance(value, bool):
        raise RenewalConfigError("threshold_days must be an int")
    if value < 0:
        raise RenewalConfigError(f"threshold_days must be non-negative: {value}")


def _coerce_date(value: date) -> date:
    if isinstance(value, datetime):
        return value.date()
    return value


def _require_non_empty_string(value: object, label: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise RenewalConfigError(f"{label} must be a non-empty string")
