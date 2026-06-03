from datetime import date, datetime
from pathlib import Path

import pytest

from cfwild.renew import (
    DEFAULT_HOOK_DIR,
    DEFAULT_LINEAGE_ROOT,
    DEFAULT_NGINX_RELOAD_COMMAND,
    DEFAULT_ON_CALENDAR,
    DEFAULT_RANDOMIZED_DELAY_SEC,
    DEFAULT_RENEWAL_THRESHOLD_DAYS,
    DEPLOY_HOOK_MODE,
    DEPLOY_HOOK_SHEBANG,
    RENEWED_LINEAGE_ENV_VAR,
    NginxDeployHook,
    RenewalConfigError,
    SystemdRenewService,
    SystemdRenewTimer,
    TimerStatus,
    deploy_hook_install_path,
    is_renewal_due,
    parse_list_timers,
    render_deploy_hook,
    render_renew_service,
    render_renew_timer,
)


def _service(**overrides) -> SystemdRenewService:
    defaults = dict(
        description="cfwild renewal job",
        certbot_path=Path("/usr/bin/certbot"),
    )
    defaults.update(overrides)
    return SystemdRenewService(**defaults)


def _timer(**overrides) -> SystemdRenewTimer:
    defaults = dict(
        description="cfwild renewal twice daily",
        service_unit="cfwild-renew.service",
    )
    defaults.update(overrides)
    return SystemdRenewTimer(**defaults)


def _hook(**overrides) -> NginxDeployHook:
    defaults = dict(apex_domain="example.test")
    defaults.update(overrides)
    return NginxDeployHook(**defaults)


# ---- defaults ----


def test_defaults_match_documented_constants():
    assert DEFAULT_ON_CALENDAR == "*-*-* 00,12:00:00"
    assert DEFAULT_RANDOMIZED_DELAY_SEC == 43200
    assert DEFAULT_NGINX_RELOAD_COMMAND == "systemctl reload nginx"
    assert DEFAULT_RENEWAL_THRESHOLD_DAYS == 30
    assert DEFAULT_LINEAGE_ROOT == Path("/etc/letsencrypt/live")
    assert DEFAULT_HOOK_DIR == Path("/etc/letsencrypt/renewal-hooks/deploy")
    assert DEPLOY_HOOK_MODE == 0o750
    assert DEPLOY_HOOK_SHEBANG == "#!/bin/sh"
    assert RENEWED_LINEAGE_ENV_VAR == "RENEWED_LINEAGE"


# ---- render_renew_service ----


def test_render_service_has_unit_and_service_sections():
    unit = render_renew_service(_service())
    assert "[Unit]" in unit
    assert "[Service]" in unit
    assert "Description=cfwild renewal job" in unit


def test_render_service_waits_for_network_online():
    unit = render_renew_service(_service())
    assert "After=network-online.target" in unit
    assert "Wants=network-online.target" in unit


def test_render_service_is_oneshot_with_certbot_renew():
    unit = render_renew_service(_service())
    assert "Type=oneshot" in unit
    assert "ExecStart=/usr/bin/certbot renew --quiet --agree-tos" in unit


def test_render_service_emits_nice_and_hardening_lines():
    unit = render_renew_service(_service(nice=15))
    assert "Nice=15" in unit
    assert "PrivateTmp=true" in unit
    assert "ProtectSystem=full" in unit
    assert "ProtectHome=true" in unit
    assert "NoNewPrivileges=true" in unit


def test_render_service_includes_environment_file_when_provided():
    unit = render_renew_service(
        _service(environment_file=Path("/etc/letsencrypt/cfwild.env")),
    )
    assert "EnvironmentFile=/etc/letsencrypt/cfwild.env" in unit


def test_render_service_omits_environment_file_when_absent():
    unit = render_renew_service(_service())
    assert "EnvironmentFile=" not in unit


def test_render_service_rejects_relative_certbot_path():
    with pytest.raises(RenewalConfigError, match="absolute"):
        render_renew_service(_service(certbot_path=Path("certbot")))


def test_render_service_rejects_non_path_certbot():
    with pytest.raises(RenewalConfigError, match="pathlib.Path"):
        render_renew_service(_service(certbot_path="/usr/bin/certbot"))


def test_render_service_rejects_relative_environment_file():
    with pytest.raises(RenewalConfigError, match="absolute"):
        render_renew_service(_service(environment_file=Path("cfwild.env")))


def test_render_service_rejects_empty_description():
    with pytest.raises(RenewalConfigError, match="non-empty"):
        render_renew_service(_service(description="   "))


def test_render_service_rejects_out_of_range_nice():
    with pytest.raises(RenewalConfigError, match=r"\[-20, 19\]"):
        render_renew_service(_service(nice=20))


def test_render_service_rejects_non_int_nice():
    with pytest.raises(RenewalConfigError, match="int"):
        render_renew_service(_service(nice=True))


def test_render_service_rejects_injection_chars_in_certbot_path():
    with pytest.raises(RenewalConfigError, match="illegal"):
        render_renew_service(_service(certbot_path=Path("/usr/bin/certbot;rm")))


# ---- render_renew_timer ----


def test_render_timer_has_three_sections():
    unit = render_renew_timer(_timer())
    assert "[Unit]" in unit
    assert "[Timer]" in unit
    assert "[Install]" in unit


def test_render_timer_uses_default_oncalendar_twice_daily():
    unit = render_renew_timer(_timer())
    assert f"OnCalendar={DEFAULT_ON_CALENDAR}" in unit


def test_render_timer_uses_default_randomized_delay():
    unit = render_renew_timer(_timer())
    assert f"RandomizedDelaySec={DEFAULT_RANDOMIZED_DELAY_SEC}" in unit


def test_render_timer_persistent_true_by_default():
    unit = render_renew_timer(_timer())
    assert "Persistent=true" in unit


def test_render_timer_persistent_false_when_disabled():
    unit = render_renew_timer(_timer(persistent=False))
    assert "Persistent=false" in unit


def test_render_timer_targets_service_unit():
    unit = render_renew_timer(_timer(service_unit="cfwild-renew.service"))
    assert "Unit=cfwild-renew.service" in unit


def test_render_timer_install_into_timers_target():
    unit = render_renew_timer(_timer())
    assert "WantedBy=timers.target" in unit


def test_render_timer_accepts_custom_oncalendar():
    unit = render_renew_timer(_timer(on_calendar="daily"))
    assert "OnCalendar=daily" in unit


def test_render_timer_rejects_non_service_unit_name():
    with pytest.raises(RenewalConfigError, match=".service"):
        render_renew_timer(_timer(service_unit="cfwild-renew.timer"))


def test_render_timer_rejects_unit_name_with_spaces():
    with pytest.raises(RenewalConfigError, match="illegal"):
        render_renew_timer(_timer(service_unit="cfwild renew.service"))


def test_render_timer_rejects_negative_delay():
    with pytest.raises(RenewalConfigError, match="non-negative"):
        render_renew_timer(_timer(randomized_delay_sec=-1))


def test_render_timer_rejects_non_bool_persistent():
    with pytest.raises(RenewalConfigError, match="bool"):
        render_renew_timer(_timer(persistent="yes"))


def test_render_timer_rejects_oncalendar_with_shell_metachars():
    with pytest.raises(RenewalConfigError, match="illegal"):
        render_renew_timer(_timer(on_calendar="daily; rm"))


# ---- render_deploy_hook ----


def test_render_deploy_hook_starts_with_posix_shebang():
    script = render_deploy_hook(_hook())
    assert script.startswith("#!/bin/sh\n")


def test_render_deploy_hook_uses_strict_shell_mode():
    script = render_deploy_hook(_hook())
    assert "set -eu" in script


def test_render_deploy_hook_short_circuits_when_renewed_lineage_unset():
    script = render_deploy_hook(_hook())
    assert f'"${{{RENEWED_LINEAGE_ENV_VAR}:-}}"' in script
    assert "exit 0" in script


def test_render_deploy_hook_pins_expected_lineage_path():
    script = render_deploy_hook(_hook(apex_domain="example.test"))
    assert 'EXPECTED_LINEAGE="/etc/letsencrypt/live/example.test"' in script


def test_render_deploy_hook_compares_renewed_lineage_against_expected():
    script = render_deploy_hook(_hook())
    assert f'"${RENEWED_LINEAGE_ENV_VAR}" != "$EXPECTED_LINEAGE"' in script


def test_render_deploy_hook_invokes_default_reload_command():
    script = render_deploy_hook(_hook())
    assert "systemctl reload nginx" in script


def test_render_deploy_hook_accepts_custom_reload_command():
    script = render_deploy_hook(_hook(reload_command="nginx -s reload"))
    assert "nginx -s reload" in script
    assert "systemctl reload nginx" not in script


def test_render_deploy_hook_respects_custom_lineage_root():
    script = render_deploy_hook(_hook(lineage_root=Path("/var/lib/letsencrypt/live")))
    assert 'EXPECTED_LINEAGE="/var/lib/letsencrypt/live/example.test"' in script


def test_render_deploy_hook_rejects_apex_with_wildcard():
    with pytest.raises(RenewalConfigError, match="wildcard"):
        render_deploy_hook(_hook(apex_domain="*.example.test"))


def test_render_deploy_hook_rejects_single_label_apex():
    with pytest.raises(RenewalConfigError, match="2 labels"):
        render_deploy_hook(_hook(apex_domain="localhost"))


def test_render_deploy_hook_rejects_reload_command_with_newline():
    with pytest.raises(RenewalConfigError, match="illegal"):
        render_deploy_hook(_hook(reload_command="systemctl reload nginx\nrm -rf /"))


def test_render_deploy_hook_rejects_reload_command_with_backtick():
    with pytest.raises(RenewalConfigError, match="illegal"):
        render_deploy_hook(_hook(reload_command="systemctl reload `whoami`"))


def test_render_deploy_hook_rejects_reload_command_with_command_substitution():
    with pytest.raises(RenewalConfigError, match="illegal"):
        render_deploy_hook(_hook(reload_command="systemctl reload $(whoami)"))


def test_render_deploy_hook_rejects_relative_lineage_root():
    with pytest.raises(RenewalConfigError, match="absolute"):
        render_deploy_hook(_hook(lineage_root=Path("relative/live")))


# ---- deploy_hook_install_path ----


def test_deploy_hook_install_path_uses_apex_filename():
    path = deploy_hook_install_path(_hook())
    assert path == Path("/etc/letsencrypt/renewal-hooks/deploy/example.test.sh")


def test_deploy_hook_install_path_accepts_custom_hook_dir():
    path = deploy_hook_install_path(_hook(), hook_dir=Path("/opt/hooks"))
    assert path == Path("/opt/hooks/example.test.sh")


def test_deploy_hook_install_path_rejects_relative_hook_dir():
    with pytest.raises(RenewalConfigError, match="absolute"):
        deploy_hook_install_path(_hook(), hook_dir=Path("hooks"))


# ---- is_renewal_due ----


def test_is_renewal_due_true_when_expiry_within_threshold():
    assert is_renewal_due("2026-07-01", date(2026, 6, 15)) is True


def test_is_renewal_due_false_when_expiry_far_off():
    assert is_renewal_due("2026-08-30", date(2026, 6, 1)) is False


def test_is_renewal_due_true_on_threshold_boundary():
    assert is_renewal_due("2026-07-01", date(2026, 6, 1)) is True


def test_is_renewal_due_true_when_already_expired():
    assert is_renewal_due("2026-05-01", date(2026, 6, 1)) is True


def test_is_renewal_due_respects_custom_threshold():
    assert is_renewal_due("2026-07-15", date(2026, 6, 1), threshold_days=7) is False
    assert is_renewal_due("2026-06-05", date(2026, 6, 1), threshold_days=7) is True


def test_is_renewal_due_accepts_datetime_for_today():
    assert is_renewal_due("2026-07-01", datetime(2026, 6, 15, 12, 0)) is True


def test_is_renewal_due_rejects_malformed_expiry():
    with pytest.raises(RenewalConfigError, match="YYYY-MM-DD"):
        is_renewal_due("July 1 2026", date(2026, 6, 1))


def test_is_renewal_due_rejects_non_date_today():
    with pytest.raises(RenewalConfigError, match="date"):
        is_renewal_due("2026-07-01", "2026-06-01")


def test_is_renewal_due_rejects_negative_threshold():
    with pytest.raises(RenewalConfigError, match="non-negative"):
        is_renewal_due("2026-07-01", date(2026, 6, 1), threshold_days=-1)


def test_is_renewal_due_rejects_bool_threshold():
    with pytest.raises(RenewalConfigError, match="int"):
        is_renewal_due("2026-07-01", date(2026, 6, 1), threshold_days=True)


# ---- parse_list_timers ----


def _list_timers_sample() -> str:
    return (
        "NEXT                         LEFT     LAST PASSED UNIT                  ACTIVATES\n"
        "Wed 2026-06-03 12:34:56 UTC  5h left  -    -      cfwild-renew.timer    cfwild-renew.service\n"
        "Thu 2026-06-04 06:00:00 UTC  23h left -    -      other.timer           other.service\n"
        "\n"
        "2 timers listed.\n"
    )


def test_parse_list_timers_returns_status_for_matching_unit():
    status = parse_list_timers(_list_timers_sample(), "cfwild-renew.timer")
    assert isinstance(status, TimerStatus)
    assert status.unit == "cfwild-renew.timer"
    assert "2026-06-03 12:34:56" in status.next_fire


def test_parse_list_timers_finds_unit_listed_second():
    status = parse_list_timers(_list_timers_sample(), "other.timer")
    assert status.unit == "other.timer"
    assert "2026-06-04 06:00:00" in status.next_fire


def test_parse_list_timers_raises_when_unit_missing():
    with pytest.raises(RenewalConfigError, match="not include unit"):
        parse_list_timers(_list_timers_sample(), "missing.timer")


def test_parse_list_timers_rejects_non_timer_unit_name():
    with pytest.raises(RenewalConfigError, match=".timer"):
        parse_list_timers(_list_timers_sample(), "cfwild-renew.service")


# ---- public surface re-exports ----


def test_public_surface_exposes_renew_symbols():
    import cfwild

    assert cfwild.SystemdRenewService is SystemdRenewService
    assert cfwild.SystemdRenewTimer is SystemdRenewTimer
    assert cfwild.NginxDeployHook is NginxDeployHook
    assert cfwild.RenewalConfigError is RenewalConfigError
    assert cfwild.is_renewal_due is is_renewal_due
    assert cfwild.render_renew_service is render_renew_service
    assert cfwild.render_renew_timer is render_renew_timer
    assert cfwild.render_deploy_hook is render_deploy_hook
