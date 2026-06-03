import pytest

from cfwild.install import (
    DNS_CLOUDFLARE_PLUGIN,
    InstallError,
    assert_certbot_version_at_least,
    assert_dns_cloudflare_available,
    parse_certbot_version,
    parse_plugin_names,
)

PLUGINS_OUTPUT_WITH_DNS_CLOUDFLARE = """\
Saving debug log to /var/log/letsencrypt/letsencrypt.log

- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -
* dns-cloudflare
Description: Obtain certificates using a DNS TXT record (if you are using
Cloudflare for DNS).
Interfaces: Authenticator, Plugin
Entry point: EntryPoint(name='dns-cloudflare', ...)

* webroot
Description: Place files in webroot directory.
Interfaces: Authenticator, Plugin
Entry point: EntryPoint(name='webroot', ...)
- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -
"""

PLUGINS_OUTPUT_WITHOUT_DNS_CLOUDFLARE = """\
Saving debug log to /var/log/letsencrypt/letsencrypt.log

- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -
* webroot
Description: Place files in webroot directory.
- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -
"""


def test_parse_plugin_names_pulls_dns_cloudflare_and_webroot():
    plugins = parse_plugin_names(PLUGINS_OUTPUT_WITH_DNS_CLOUDFLARE)
    assert "dns-cloudflare" in plugins
    assert "webroot" in plugins


def test_parse_plugin_names_returns_empty_for_no_plugins():
    plugins = parse_plugin_names("Saving debug log to /var/log/letsencrypt/letsencrypt.log\n")
    assert plugins == []


def test_parse_plugin_names_ignores_description_lines_starting_with_dash():
    output = """\
* dns-cloudflare
- - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - - -
* manual
"""
    plugins = parse_plugin_names(output)
    assert plugins == ["dns-cloudflare", "manual"]


def test_assert_dns_cloudflare_available_passes_when_present():
    assert_dns_cloudflare_available(["webroot", DNS_CLOUDFLARE_PLUGIN, "manual"])


def test_assert_dns_cloudflare_available_raises_when_missing():
    with pytest.raises(InstallError, match=DNS_CLOUDFLARE_PLUGIN):
        assert_dns_cloudflare_available(["webroot", "manual"])


def test_assert_dns_cloudflare_available_raises_with_empty_list():
    with pytest.raises(InstallError, match=DNS_CLOUDFLARE_PLUGIN):
        assert_dns_cloudflare_available([])


def test_end_to_end_plugins_pipeline_accepts_real_output():
    plugins = parse_plugin_names(PLUGINS_OUTPUT_WITH_DNS_CLOUDFLARE)
    assert_dns_cloudflare_available(plugins)


def test_end_to_end_plugins_pipeline_rejects_missing_authenticator():
    plugins = parse_plugin_names(PLUGINS_OUTPUT_WITHOUT_DNS_CLOUDFLARE)
    with pytest.raises(InstallError):
        assert_dns_cloudflare_available(plugins)


def test_parse_certbot_version_full_semver():
    assert parse_certbot_version("certbot 2.7.4\n") == (2, 7, 4)


def test_parse_certbot_version_missing_patch_defaults_to_zero():
    assert parse_certbot_version("certbot 1.22\n") == (1, 22, 0)


def test_parse_certbot_version_ignores_trailing_garbage():
    assert parse_certbot_version("certbot 2.10.0 (extra build tag)\n") == (2, 10, 0)


def test_parse_certbot_version_rejects_empty_output():
    with pytest.raises(InstallError, match="could not parse"):
        parse_certbot_version("")


def test_parse_certbot_version_rejects_unrelated_output():
    with pytest.raises(InstallError, match="could not parse"):
        parse_certbot_version("openssl 3.0.2\n")


def test_assert_certbot_version_at_least_accepts_equal():
    assert_certbot_version_at_least((1, 22, 0))


def test_assert_certbot_version_at_least_accepts_newer():
    assert_certbot_version_at_least((2, 0, 0))


def test_assert_certbot_version_at_least_rejects_older_minor():
    with pytest.raises(InstallError, match="older than minimum"):
        assert_certbot_version_at_least((1, 21, 0))


def test_assert_certbot_version_at_least_rejects_older_major():
    with pytest.raises(InstallError, match="older than minimum"):
        assert_certbot_version_at_least((0, 99, 99))


def test_assert_certbot_version_at_least_honours_custom_minimum():
    assert_certbot_version_at_least((2, 5, 0), minimum=(2, 0, 0))
    with pytest.raises(InstallError):
        assert_certbot_version_at_least((1, 99, 0), minimum=(2, 0, 0))
