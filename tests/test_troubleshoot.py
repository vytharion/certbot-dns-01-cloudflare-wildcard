from pathlib import Path

import pytest

from cfwild.troubleshoot import (
    DEFAULT_CERTBOT_PATH,
    DIAGNOSIS_MISSING_TXT,
    DIAGNOSIS_PROPAGATION_TIMEOUT,
    DIAGNOSIS_RATE_LIMITED,
    DIAGNOSIS_TOKEN_REJECTED,
    DIAGNOSIS_UNKNOWN,
    DRY_RUN_EXIT_OK,
    DryRunDiagnosis,
    DryRunError,
    DryRunRequest,
    DryRunResult,
    build_dry_run_command,
    classify_dry_run_failure,
    format_diagnosis_report,
    summarize_dry_run,
)


def _request(**overrides) -> DryRunRequest:
    defaults = dict(lineage_name="example.test")
    defaults.update(overrides)
    return DryRunRequest(**defaults)


# ---- defaults ----


def test_defaults_match_documented_constants():
    assert DEFAULT_CERTBOT_PATH == Path("/usr/bin/certbot")
    assert DRY_RUN_EXIT_OK == 0
    assert DIAGNOSIS_MISSING_TXT == "missing-txt-record"
    assert DIAGNOSIS_TOKEN_REJECTED == "token-rejected"
    assert DIAGNOSIS_PROPAGATION_TIMEOUT == "propagation-timeout"
    assert DIAGNOSIS_RATE_LIMITED == "rate-limited"
    assert DIAGNOSIS_UNKNOWN == "unknown-failure"


# ---- build_dry_run_command ----


def test_build_dry_run_command_uses_renew_with_cert_name_and_dry_run():
    command = build_dry_run_command(_request())
    assert command[0] == "/usr/bin/certbot"
    assert command[1] == "renew"
    assert "--cert-name" in command
    assert "example.test" in command
    assert "--dry-run" in command
    assert "--non-interactive" in command


def test_build_dry_run_command_omits_optional_dirs_by_default():
    command = build_dry_run_command(_request())
    assert "--config-dir" not in command
    assert "--logs-dir" not in command


def test_build_dry_run_command_includes_config_dir_when_provided():
    command = build_dry_run_command(
        _request(config_dir=Path("/etc/letsencrypt")),
    )
    assert "--config-dir" in command
    assert "/etc/letsencrypt" in command


def test_build_dry_run_command_includes_logs_dir_when_provided():
    command = build_dry_run_command(
        _request(logs_dir=Path("/var/log/letsencrypt")),
    )
    assert "--logs-dir" in command
    assert "/var/log/letsencrypt" in command


def test_build_dry_run_command_respects_custom_certbot_path():
    command = build_dry_run_command(
        _request(certbot_path=Path("/opt/certbot/bin/certbot")),
    )
    assert command[0] == "/opt/certbot/bin/certbot"


def test_build_dry_run_command_rejects_empty_lineage():
    with pytest.raises(DryRunError, match="non-empty"):
        build_dry_run_command(_request(lineage_name=""))


def test_build_dry_run_command_rejects_lineage_with_shell_metachars():
    with pytest.raises(DryRunError, match="illegal"):
        build_dry_run_command(_request(lineage_name="example.test;rm -rf /"))


def test_build_dry_run_command_rejects_relative_certbot_path():
    with pytest.raises(DryRunError, match="absolute"):
        build_dry_run_command(_request(certbot_path=Path("certbot")))


def test_build_dry_run_command_rejects_non_path_certbot_path():
    with pytest.raises(DryRunError, match="pathlib.Path"):
        build_dry_run_command(_request(certbot_path="/usr/bin/certbot"))


def test_build_dry_run_command_rejects_relative_config_dir():
    with pytest.raises(DryRunError, match="absolute"):
        build_dry_run_command(_request(config_dir=Path("etc/letsencrypt")))


def test_build_dry_run_command_rejects_relative_logs_dir():
    with pytest.raises(DryRunError, match="absolute"):
        build_dry_run_command(_request(logs_dir=Path("var/log/letsencrypt")))


# ---- classify_dry_run_failure ----


def test_classify_returns_empty_tuple_when_no_known_patterns():
    findings = classify_dry_run_failure("everything is fine", "")
    assert findings == ()


def test_classify_detects_nxdomain_missing_txt_record():
    stderr = (
        "Failed authorization procedure. example.test (dns-01): "
        "urn:ietf:params:acme:error:dns :: DNS problem: NXDOMAIN looking up "
        "TXT for _acme-challenge.example.test - check that a DNS record exists "
        "for this domain\n"
    )
    findings = classify_dry_run_failure("", stderr)
    codes = [f.code for f in findings]
    assert DIAGNOSIS_MISSING_TXT in codes


def test_classify_detects_incorrect_txt_record():
    findings = classify_dry_run_failure("", "Detail: Incorrect TXT record")
    assert any(f.code == DIAGNOSIS_MISSING_TXT for f in findings)


def test_classify_detects_no_txt_record_found_phrase():
    findings = classify_dry_run_failure("No TXT record found", "")
    assert any(f.code == DIAGNOSIS_MISSING_TXT for f in findings)


def test_classify_detects_servfail_as_propagation_timeout():
    findings = classify_dry_run_failure("", "DNS problem: SERVFAIL looking up TXT")
    assert any(f.code == DIAGNOSIS_PROPAGATION_TIMEOUT for f in findings)


def test_classify_detects_self_check_failed_as_propagation_timeout():
    findings = classify_dry_run_failure("self-check failed", "")
    assert any(f.code == DIAGNOSIS_PROPAGATION_TIMEOUT for f in findings)


def test_classify_detects_hasnt_propagated_phrase():
    findings = classify_dry_run_failure("", "TXT record hasn't propagated yet")
    assert any(f.code == DIAGNOSIS_PROPAGATION_TIMEOUT for f in findings)


def test_classify_detects_invalid_api_token_as_token_rejected():
    findings = classify_dry_run_failure("", "Cloudflare API error: Invalid API Token")
    assert any(f.code == DIAGNOSIS_TOKEN_REJECTED for f in findings)


def test_classify_detects_http_401_as_token_rejected():
    findings = classify_dry_run_failure("HTTP 401 Unauthorized", "")
    assert any(f.code == DIAGNOSIS_TOKEN_REJECTED for f in findings)


def test_classify_detects_http_403_as_token_rejected():
    findings = classify_dry_run_failure("", "request failed with HTTP 403")
    assert any(f.code == DIAGNOSIS_TOKEN_REJECTED for f in findings)


def test_classify_detects_zone_id_lookup_failure_as_token_rejected():
    findings = classify_dry_run_failure(
        "Unable to determine zone_id for example.test", ""
    )
    assert any(f.code == DIAGNOSIS_TOKEN_REJECTED for f in findings)


def test_classify_detects_rate_limited_keyword():
    findings = classify_dry_run_failure("", "urn:ietf:params:acme:error:rateLimited")
    assert any(f.code == DIAGNOSIS_RATE_LIMITED for f in findings)


def test_classify_detects_too_many_certificates_phrase():
    findings = classify_dry_run_failure("too many certificates already issued", "")
    assert any(f.code == DIAGNOSIS_RATE_LIMITED for f in findings)


def test_classify_can_return_multiple_diagnoses():
    combined_failure = (
        "DNS problem: NXDOMAIN looking up TXT for _acme-challenge.example.test\n"
        "Cloudflare API error: Invalid API Token\n"
    )
    findings = classify_dry_run_failure("", combined_failure)
    codes = {f.code for f in findings}
    assert DIAGNOSIS_MISSING_TXT in codes
    assert DIAGNOSIS_TOKEN_REJECTED in codes


def test_classify_rejects_non_string_stdout():
    with pytest.raises(DryRunError, match="stdout"):
        classify_dry_run_failure(123, "")


def test_classify_rejects_non_string_stderr():
    with pytest.raises(DryRunError, match="stderr"):
        classify_dry_run_failure("", None)


def test_classify_diagnoses_carry_remediation_advice():
    findings = classify_dry_run_failure("Invalid API Token", "")
    assert len(findings) == 1
    finding = findings[0]
    assert isinstance(finding, DryRunDiagnosis)
    assert finding.summary
    assert finding.remediation
    assert "Zone.DNS:Edit" in finding.remediation


# ---- summarize_dry_run ----


def test_summarize_succeeded_when_exit_code_is_zero():
    result = summarize_dry_run(
        exit_code=DRY_RUN_EXIT_OK,
        stdout="Congratulations, all simulated renewals succeeded",
        stderr="",
        lineage_name="example.test",
    )
    assert result.succeeded is True
    assert result.exit_code == 0
    assert result.lineage_name == "example.test"
    assert result.diagnoses == ()


def test_summarize_failed_yields_known_diagnoses():
    result = summarize_dry_run(
        exit_code=1,
        stdout="",
        stderr="DNS problem: NXDOMAIN looking up TXT for _acme-challenge.example.test",
        lineage_name="example.test",
    )
    assert result.succeeded is False
    assert result.exit_code == 1
    codes = [d.code for d in result.diagnoses]
    assert DIAGNOSIS_MISSING_TXT in codes


def test_summarize_failed_falls_back_to_unknown_diagnosis():
    result = summarize_dry_run(
        exit_code=1,
        stdout="generic crash, no helpful keyword",
        stderr="",
        lineage_name="example.test",
    )
    assert result.succeeded is False
    assert len(result.diagnoses) == 1
    assert result.diagnoses[0].code == DIAGNOSIS_UNKNOWN


def test_summarize_rejects_negative_exit_code():
    with pytest.raises(DryRunError, match="non-negative"):
        summarize_dry_run(
            exit_code=-1,
            stdout="",
            stderr="",
            lineage_name="example.test",
        )


def test_summarize_rejects_bool_exit_code():
    with pytest.raises(DryRunError, match="int"):
        summarize_dry_run(
            exit_code=True,
            stdout="",
            stderr="",
            lineage_name="example.test",
        )


def test_summarize_rejects_empty_lineage():
    with pytest.raises(DryRunError, match="non-empty"):
        summarize_dry_run(
            exit_code=0,
            stdout="",
            stderr="",
            lineage_name="",
        )


# ---- format_diagnosis_report ----


def test_format_report_success_message_is_concise():
    result = DryRunResult(
        succeeded=True,
        exit_code=0,
        lineage_name="example.test",
    )
    text = format_diagnosis_report(result)
    assert "example.test" in text
    assert "succeeded" in text
    assert "FAILED" not in text


def test_format_report_failure_lists_each_diagnosis_with_remediation():
    result = summarize_dry_run(
        exit_code=1,
        stdout="",
        stderr=(
            "DNS problem: NXDOMAIN looking up TXT for _acme-challenge.example.test\n"
            "Invalid API Token\n"
        ),
        lineage_name="example.test",
    )
    text = format_diagnosis_report(result)
    assert "FAILED" in text
    assert "exit code 1" in text
    assert DIAGNOSIS_MISSING_TXT in text
    assert DIAGNOSIS_TOKEN_REJECTED in text
    assert "fix:" in text


def test_format_report_rejects_non_result_input():
    with pytest.raises(DryRunError, match="DryRunResult"):
        format_diagnosis_report({"succeeded": True})


# ---- public surface re-exports ----


def test_public_surface_exposes_troubleshoot_symbols():
    import cfwild

    assert cfwild.DryRunRequest is DryRunRequest
    assert cfwild.DryRunResult is DryRunResult
    assert cfwild.DryRunDiagnosis is DryRunDiagnosis
    assert cfwild.DryRunError is DryRunError
    assert cfwild.build_dry_run_command is build_dry_run_command
    assert cfwild.classify_dry_run_failure is classify_dry_run_failure
    assert cfwild.summarize_dry_run is summarize_dry_run
    assert cfwild.format_diagnosis_report is format_diagnosis_report
    assert cfwild.DIAGNOSIS_MISSING_TXT == DIAGNOSIS_MISSING_TXT
