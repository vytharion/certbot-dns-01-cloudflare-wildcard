from pathlib import Path

import pytest

from cfwild.nginx import (
    DEFAULT_HSTS_MAX_AGE,
    HTTP_PORT,
    HTTPS_PORT,
    NginxConfigError,
    NginxServerBlockSpec,
    ParsedServerBlock,
    assert_hostname_within_apex,
    assert_redirect_present,
    parse_server_block,
    render_server_block,
)


def _spec(**overrides) -> NginxServerBlockSpec:
    defaults = dict(
        apex_domain="example.test",
        hostname="app.example.test",
        fullchain_path=Path("/etc/letsencrypt/live/example.test/fullchain.pem"),
        privkey_path=Path("/etc/letsencrypt/live/example.test/privkey.pem"),
        upstream="127.0.0.1:8080",
    )
    defaults.update(overrides)
    return NginxServerBlockSpec(**defaults)


def test_render_emits_http_redirect_server_block():
    config = render_server_block(_spec())
    assert f"listen {HTTP_PORT};" in config
    assert "return 301 https://$host$request_uri;" in config


def test_render_emits_https_block_with_cert_paths():
    config = render_server_block(_spec())
    assert f"listen {HTTPS_PORT} ssl http2;" in config
    assert "ssl_certificate /etc/letsencrypt/live/example.test/fullchain.pem;" in config
    assert "ssl_certificate_key /etc/letsencrypt/live/example.test/privkey.pem;" in config


def test_render_includes_modern_tls_protocols():
    config = render_server_block(_spec())
    assert "ssl_protocols TLSv1.2 TLSv1.3;" in config
    assert "ssl_prefer_server_ciphers off;" in config


def test_render_emits_hsts_header_by_default():
    config = render_server_block(_spec())
    assert f"max-age={DEFAULT_HSTS_MAX_AGE}" in config
    assert "Strict-Transport-Security" in config
    assert "includeSubDomains" in config


def test_render_skips_hsts_when_disabled():
    config = render_server_block(_spec(enable_hsts=False))
    assert "Strict-Transport-Security" not in config


def test_render_uses_custom_hsts_max_age():
    config = render_server_block(_spec(hsts_max_age=86400))
    assert "max-age=86400" in config


def test_render_proxies_to_upstream_with_forwarded_headers():
    config = render_server_block(_spec(upstream="127.0.0.1:9000"))
    assert "proxy_pass http://127.0.0.1:9000;" in config
    assert "proxy_set_header X-Forwarded-Proto https;" in config
    assert "proxy_set_header Host $host;" in config


def test_render_lists_extra_server_names_after_primary():
    config = render_server_block(_spec(
        extra_server_names=("api.example.test", "admin.example.test"),
    ))
    assert "server_name app.example.test api.example.test admin.example.test;" in config


def test_render_emits_ipv4_and_ipv6_listeners():
    config = render_server_block(_spec())
    assert f"listen [::]:{HTTP_PORT};" in config
    assert f"listen [::]:{HTTPS_PORT} ssl http2;" in config


def test_render_for_apex_only_hostname():
    config = render_server_block(_spec(hostname="example.test"))
    assert "server_name example.test;" in config


def test_assert_hostname_within_apex_accepts_apex_itself():
    assert_hostname_within_apex("example.test", "example.test")


def test_assert_hostname_within_apex_accepts_direct_subdomain():
    assert_hostname_within_apex("example.test", "app.example.test")


def test_assert_hostname_within_apex_accepts_nested_subdomain():
    assert_hostname_within_apex("example.test", "deep.app.example.test")


def test_assert_hostname_within_apex_rejects_different_apex():
    with pytest.raises(NginxConfigError, match="not covered"):
        assert_hostname_within_apex("example.test", "app.example.org")


def test_assert_hostname_within_apex_rejects_apex_substring_trick():
    with pytest.raises(NginxConfigError, match="not covered"):
        assert_hostname_within_apex("example.test", "notexample.test")


def test_render_rejects_hostname_outside_apex():
    with pytest.raises(NginxConfigError):
        render_server_block(_spec(hostname="other.test"))


def test_render_rejects_extra_server_name_outside_apex():
    with pytest.raises(NginxConfigError):
        render_server_block(_spec(extra_server_names=("api.other.test",)))


def test_render_rejects_relative_cert_path():
    with pytest.raises(NginxConfigError, match="absolute"):
        render_server_block(_spec(fullchain_path=Path("relative/fullchain.pem")))


def test_render_rejects_upstream_without_port():
    with pytest.raises(NginxConfigError, match="host:port"):
        render_server_block(_spec(upstream="127.0.0.1"))


def test_render_rejects_upstream_with_injection_chars():
    with pytest.raises(NginxConfigError, match="illegal characters"):
        render_server_block(_spec(upstream="127.0.0.1:8080;rm -rf /"))


def test_render_rejects_upstream_port_out_of_range():
    with pytest.raises(NginxConfigError, match="out of range"):
        render_server_block(_spec(upstream="127.0.0.1:99999"))


def test_render_rejects_apex_wildcard_literal():
    with pytest.raises(NginxConfigError, match="wildcard"):
        render_server_block(_spec(apex_domain="*.example.test"))


def test_render_rejects_hostname_wildcard_literal():
    with pytest.raises(NginxConfigError, match="wildcard"):
        render_server_block(_spec(hostname="*.example.test"))


def test_render_rejects_negative_hsts_max_age():
    with pytest.raises(NginxConfigError, match="non-negative"):
        render_server_block(_spec(hsts_max_age=-1))


def test_render_rejects_non_path_cert():
    with pytest.raises(NginxConfigError, match="pathlib.Path"):
        render_server_block(_spec(fullchain_path="/etc/letsencrypt/live/example.test/fullchain.pem"))


def test_assert_redirect_present_on_rendered_config():
    config = render_server_block(_spec())
    assert_redirect_present(config)


def test_assert_redirect_present_accepts_302():
    assert_redirect_present("    return 302 https://example.test$request_uri;\n")


def test_assert_redirect_present_rejects_https_only_config():
    https_only = (
        "server {\n"
        "    listen 443 ssl;\n"
        "    server_name app.example.test;\n"
        "}\n"
    )
    with pytest.raises(NginxConfigError, match="no HTTP-to-HTTPS"):
        assert_redirect_present(https_only)


def test_assert_redirect_present_rejects_internal_redirect():
    config_with_internal_only = "    return 301 /healthz;\n"
    with pytest.raises(NginxConfigError):
        assert_redirect_present(config_with_internal_only)


def test_parse_server_block_extracts_listeners_and_cert_paths():
    config = render_server_block(_spec())
    parsed = parse_server_block(config)
    assert "80" in parsed.listens
    assert "443 ssl http2" in parsed.listens
    assert "[::]:80" in parsed.listens
    assert "[::]:443 ssl http2" in parsed.listens
    assert parsed.server_names.count("app.example.test") == 2
    assert parsed.ssl_certificate == "/etc/letsencrypt/live/example.test/fullchain.pem"
    assert parsed.ssl_certificate_key == "/etc/letsencrypt/live/example.test/privkey.pem"


def test_parse_server_block_returns_none_for_missing_cert():
    parsed = parse_server_block(
        "server {\n    listen 80;\n    server_name x.example.test;\n}\n"
    )
    assert parsed.ssl_certificate is None
    assert parsed.ssl_certificate_key is None


def test_parse_server_block_accepts_multiple_server_names_on_one_line():
    parsed = parse_server_block("    server_name app.example.test api.example.test;\n")
    assert parsed.server_names == ["app.example.test", "api.example.test"]


def test_parse_server_block_returns_dataclass_instance():
    parsed = parse_server_block("")
    assert isinstance(parsed, ParsedServerBlock)
    assert parsed.listens == []
    assert parsed.server_names == []
