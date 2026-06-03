from pathlib import Path

import pytest

from cfwild.issue import (
    DEFAULT_PROPAGATION_SECONDS,
    MIN_PROPAGATION_SECONDS,
    PRODUCTION_ACME_SERVER,
    STAGING_ACME_SERVER,
    CertbotIssueRequest,
    IssuanceResult,
    IssueError,
    assert_issuance_covers_wildcard,
    build_certbot_command,
    normalize_wildcard_domains,
    parse_issuance_output,
)

CREDS = Path("/etc/letsencrypt/secrets/cloudflare.ini")
EMAIL = "ops@example.org"
APEX = "example.org"


def _request(**overrides) -> CertbotIssueRequest:
    base = dict(
        apex_domain=APEX,
        credentials_path=CREDS,
        contact_email=EMAIL,
        server=STAGING_ACME_SERVER,
        propagation_seconds=DEFAULT_PROPAGATION_SECONDS,
        dry_run=False,
        extra_sans=(),
    )
    base.update(overrides)
    return CertbotIssueRequest(**base)


CERTBOT_SUCCESS_OUTPUT = """\
Saving debug log to /var/log/letsencrypt/letsencrypt.log
Requesting a certificate for example.org and *.example.org
Waiting 60 seconds for DNS changes to propagate

Successfully received certificate.
Certificate is saved at: /etc/letsencrypt/live/example.org/fullchain.pem
Key is saved at:         /etc/letsencrypt/live/example.org/privkey.pem
This certificate expires on 2026-09-01.
These files will be updated when the certificate renews.

NEXT STEPS:
- The certificate will need to be renewed before it expires.
"""


def test_normalize_wildcard_domains_returns_apex_and_wildcard():
    assert normalize_wildcard_domains(APEX) == [APEX, f"*.{APEX}"]


def test_normalize_wildcard_domains_rejects_apex_that_is_wildcard():
    with pytest.raises(IssueError, match="must not itself be a wildcard"):
        normalize_wildcard_domains(f"*.{APEX}")


def test_normalize_wildcard_domains_rejects_single_label():
    with pytest.raises(IssueError, match="at least 2 labels"):
        normalize_wildcard_domains("localhost")


def test_normalize_wildcard_domains_rejects_empty():
    with pytest.raises(IssueError, match="non-empty string"):
        normalize_wildcard_domains("")


def test_normalize_wildcard_domains_rejects_label_with_underscore():
    with pytest.raises(IssueError, match="invalid DNS label"):
        normalize_wildcard_domains("under_score.example.org")


def test_build_certbot_command_includes_certonly_and_non_interactive():
    cmd = build_certbot_command(_request())
    assert cmd[:2] == ["certbot", "certonly"]
    assert "--non-interactive" in cmd
    assert "--agree-tos" in cmd


def test_build_certbot_command_wires_cloudflare_plugin():
    cmd = build_certbot_command(_request())
    assert "--authenticator" in cmd
    auth_index = cmd.index("--authenticator")
    assert cmd[auth_index + 1] == "dns-cloudflare"
    assert "--dns-cloudflare-credentials" in cmd
    creds_index = cmd.index("--dns-cloudflare-credentials")
    assert cmd[creds_index + 1] == str(CREDS)


def test_build_certbot_command_pins_dns_01_challenge():
    cmd = build_certbot_command(_request())
    assert "--preferred-challenges" in cmd
    chal_index = cmd.index("--preferred-challenges")
    assert cmd[chal_index + 1] == "dns-01"


def test_build_certbot_command_emits_apex_and_wildcard_domains():
    cmd = build_certbot_command(_request())
    d_indices = [i for i, value in enumerate(cmd) if value == "-d"]
    domains = [cmd[i + 1] for i in d_indices]
    assert domains == [APEX, f"*.{APEX}"]


def test_build_certbot_command_appends_extra_sans():
    cmd = build_certbot_command(_request(extra_sans=("api.example.org",)))
    domains = [cmd[i + 1] for i, value in enumerate(cmd) if value == "-d"]
    assert domains == [APEX, f"*.{APEX}", "api.example.org"]


def test_build_certbot_command_uses_staging_by_default():
    cmd = build_certbot_command(_request())
    server_index = cmd.index("--server")
    assert cmd[server_index + 1] == STAGING_ACME_SERVER


def test_build_certbot_command_allows_production_server():
    cmd = build_certbot_command(_request(server=PRODUCTION_ACME_SERVER))
    server_index = cmd.index("--server")
    assert cmd[server_index + 1] == PRODUCTION_ACME_SERVER


def test_build_certbot_command_dry_run_appends_flag():
    cmd = build_certbot_command(_request(dry_run=True))
    assert cmd[-1] == "--dry-run"


def test_build_certbot_command_dry_run_off_omits_flag():
    cmd = build_certbot_command(_request(dry_run=False))
    assert "--dry-run" not in cmd


def test_build_certbot_command_emits_propagation_seconds_as_string():
    cmd = build_certbot_command(_request(propagation_seconds=120))
    idx = cmd.index("--dns-cloudflare-propagation-seconds")
    assert cmd[idx + 1] == "120"


def test_build_certbot_command_rejects_unsafe_propagation_value():
    with pytest.raises(IssueError, match="below safe minimum"):
        build_certbot_command(_request(propagation_seconds=MIN_PROPAGATION_SECONDS - 1))


def test_build_certbot_command_rejects_non_int_propagation():
    with pytest.raises(IssueError, match="must be an int"):
        build_certbot_command(_request(propagation_seconds="60"))


def test_build_certbot_command_rejects_bool_propagation():
    with pytest.raises(IssueError, match="must be an int"):
        build_certbot_command(_request(propagation_seconds=True))


def test_build_certbot_command_rejects_malformed_email():
    with pytest.raises(IssueError, match="contact_email"):
        build_certbot_command(_request(contact_email="not-an-email"))


def test_build_certbot_command_rejects_email_missing_host_dot():
    with pytest.raises(IssueError, match="malformed"):
        build_certbot_command(_request(contact_email="ops@localhost"))


def test_build_certbot_command_rejects_non_https_server():
    with pytest.raises(IssueError, match="https"):
        build_certbot_command(_request(server="http://acme.example/directory"))


def test_build_certbot_command_rejects_san_outside_zone():
    with pytest.raises(IssueError, match="within apex zone"):
        build_certbot_command(_request(extra_sans=("api.other.org",)))


def test_build_certbot_command_rejects_empty_san_entry():
    with pytest.raises(IssueError, match="non-empty string"):
        build_certbot_command(_request(extra_sans=("",)))


def test_build_certbot_command_accepts_subdomain_wildcard_san():
    cmd = build_certbot_command(_request(extra_sans=("*.api.example.org",)))
    domains = [cmd[i + 1] for i, value in enumerate(cmd) if value == "-d"]
    assert "*.api.example.org" in domains


def test_parse_issuance_output_extracts_paths_and_expiry():
    result = parse_issuance_output(CERTBOT_SUCCESS_OUTPUT)
    assert result.fullchain_path == Path("/etc/letsencrypt/live/example.org/fullchain.pem")
    assert result.privkey_path == Path("/etc/letsencrypt/live/example.org/privkey.pem")
    assert result.expires_on == "2026-09-01"


def test_parse_issuance_output_missing_cert_line_raises():
    output = CERTBOT_SUCCESS_OUTPUT.replace(
        "Certificate is saved at: /etc/letsencrypt/live/example.org/fullchain.pem",
        "",
    )
    with pytest.raises(IssueError, match="Certificate is saved at"):
        parse_issuance_output(output)


def test_parse_issuance_output_missing_key_line_raises():
    output = CERTBOT_SUCCESS_OUTPUT.replace(
        "Key is saved at:         /etc/letsencrypt/live/example.org/privkey.pem",
        "",
    )
    with pytest.raises(IssueError, match="Key is saved at"):
        parse_issuance_output(output)


def test_parse_issuance_output_missing_expiry_raises():
    output = CERTBOT_SUCCESS_OUTPUT.replace(
        "This certificate expires on 2026-09-01.",
        "",
    )
    with pytest.raises(IssueError, match="This certificate expires on"):
        parse_issuance_output(output)


def test_parse_issuance_output_rejects_empty_string():
    with pytest.raises(IssueError):
        parse_issuance_output("")


def test_assert_issuance_covers_wildcard_passes_for_apex_dir():
    result = parse_issuance_output(CERTBOT_SUCCESS_OUTPUT)
    assert_issuance_covers_wildcard(result, APEX)


def test_assert_issuance_covers_wildcard_rejects_mismatched_dir():
    result = IssuanceResult(
        fullchain_path=Path("/etc/letsencrypt/live/other.example/fullchain.pem"),
        privkey_path=Path("/etc/letsencrypt/live/other.example/privkey.pem"),
        expires_on="2026-09-01",
    )
    with pytest.raises(IssueError, match="expected 'example.org'"):
        assert_issuance_covers_wildcard(result, APEX)


def test_assert_issuance_covers_wildcard_rejects_bad_fullchain_filename():
    result = IssuanceResult(
        fullchain_path=Path("/etc/letsencrypt/live/example.org/chain.pem"),
        privkey_path=Path("/etc/letsencrypt/live/example.org/privkey.pem"),
        expires_on="2026-09-01",
    )
    with pytest.raises(IssueError, match="fullchain.pem"):
        assert_issuance_covers_wildcard(result, APEX)


def test_assert_issuance_covers_wildcard_rejects_bad_privkey_filename():
    result = IssuanceResult(
        fullchain_path=Path("/etc/letsencrypt/live/example.org/fullchain.pem"),
        privkey_path=Path("/etc/letsencrypt/live/example.org/key.pem"),
        expires_on="2026-09-01",
    )
    with pytest.raises(IssueError, match="privkey.pem"):
        assert_issuance_covers_wildcard(result, APEX)


def test_end_to_end_build_then_parse_round_trip():
    cmd = build_certbot_command(_request(dry_run=True))
    assert "certonly" in cmd
    result = parse_issuance_output(CERTBOT_SUCCESS_OUTPUT)
    assert_issuance_covers_wildcard(result, APEX)
