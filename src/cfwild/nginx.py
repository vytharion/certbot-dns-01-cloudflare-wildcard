from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

HTTP_PORT = 80
HTTPS_PORT = 443

DEFAULT_HSTS_MAX_AGE = 63072000  # two years, as recommended by hstspreload.org
DEFAULT_PROXY_CONNECT_TIMEOUT = "5s"
DEFAULT_PROXY_READ_TIMEOUT = "30s"

TLS_PROTOCOLS = ("TLSv1.2", "TLSv1.3")
TLS_CIPHERS = (
    "ECDHE-ECDSA-AES128-GCM-SHA256:"
    "ECDHE-RSA-AES128-GCM-SHA256:"
    "ECDHE-ECDSA-AES256-GCM-SHA384:"
    "ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-CHACHA20-POLY1305:"
    "ECDHE-RSA-CHACHA20-POLY1305"
)

_HOSTNAME_LABEL = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")
_LISTEN_DIRECTIVE = re.compile(r"^\s*listen\s+(.+?)\s*;")
_SERVER_NAME_DIRECTIVE = re.compile(r"^\s*server_name\s+(.+?)\s*;")
_SSL_CERT_DIRECTIVE = re.compile(r"^\s*ssl_certificate\s+(\S+)\s*;")
_SSL_KEY_DIRECTIVE = re.compile(r"^\s*ssl_certificate_key\s+(\S+)\s*;")
_RETURN_REDIRECT = re.compile(r"^\s*return\s+30[12]\s+https://")


class NginxConfigError(ValueError):
    pass


@dataclass(frozen=True)
class NginxServerBlockSpec:
    apex_domain: str
    hostname: str
    fullchain_path: Path
    privkey_path: Path
    upstream: str
    extra_server_names: Sequence[str] = field(default_factory=tuple)
    enable_hsts: bool = True
    hsts_max_age: int = DEFAULT_HSTS_MAX_AGE


@dataclass(frozen=True)
class ParsedServerBlock:
    listens: list[str]
    server_names: list[str]
    ssl_certificate: str | None
    ssl_certificate_key: str | None


def render_server_block(spec: NginxServerBlockSpec) -> str:
    _validate_spec(spec)
    names = _join_server_names(spec)
    http_block = _render_http_redirect(names)
    https_block = _render_https_block(spec, names)
    return f"{http_block}\n{https_block}"


def assert_hostname_within_apex(apex: str, hostname: str) -> None:
    _validate_apex_domain(apex)
    _validate_dns_name(hostname, label="hostname")
    if hostname == apex:
        return
    if hostname.endswith("." + apex):
        return
    raise NginxConfigError(
        f"hostname {hostname!r} is not covered by wildcard for apex {apex!r}"
    )


def assert_redirect_present(config_text: str) -> None:
    for raw_line in config_text.splitlines():
        if _RETURN_REDIRECT.match(raw_line):
            return
    raise NginxConfigError("no HTTP-to-HTTPS 30x redirect found in nginx config")


def parse_server_block(config_text: str) -> ParsedServerBlock:
    listens: list[str] = []
    server_names: list[str] = []
    ssl_cert: str | None = None
    ssl_key: str | None = None
    for raw_line in config_text.splitlines():
        if _capture_listen(raw_line, listens):
            continue
        if _capture_server_names(raw_line, server_names):
            continue
        cert = _match_value(_SSL_CERT_DIRECTIVE, raw_line)
        if cert is not None:
            ssl_cert = cert
            continue
        key = _match_value(_SSL_KEY_DIRECTIVE, raw_line)
        if key is not None:
            ssl_key = key
    return ParsedServerBlock(
        listens=listens,
        server_names=server_names,
        ssl_certificate=ssl_cert,
        ssl_certificate_key=ssl_key,
    )


def _join_server_names(spec: NginxServerBlockSpec) -> str:
    return " ".join((spec.hostname, *spec.extra_server_names))


def _render_http_redirect(server_names: str) -> str:
    return (
        "server {\n"
        f"    listen {HTTP_PORT};\n"
        f"    listen [::]:{HTTP_PORT};\n"
        f"    server_name {server_names};\n"
        "    return 301 https://$host$request_uri;\n"
        "}\n"
    )


def _render_https_block(spec: NginxServerBlockSpec, server_names: str) -> str:
    hsts = _render_hsts_header(spec) if spec.enable_hsts else ""
    return (
        "server {\n"
        f"    listen {HTTPS_PORT} ssl http2;\n"
        f"    listen [::]:{HTTPS_PORT} ssl http2;\n"
        f"    server_name {server_names};\n"
        "\n"
        f"    ssl_certificate {spec.fullchain_path};\n"
        f"    ssl_certificate_key {spec.privkey_path};\n"
        f"    ssl_protocols {' '.join(TLS_PROTOCOLS)};\n"
        f"    ssl_ciphers {TLS_CIPHERS};\n"
        "    ssl_prefer_server_ciphers off;\n"
        "    ssl_session_timeout 1d;\n"
        "    ssl_session_cache shared:cfwild:10m;\n"
        f"{hsts}"
        "\n"
        "    location / {\n"
        f"        proxy_pass http://{spec.upstream};\n"
        "        proxy_set_header Host $host;\n"
        "        proxy_set_header X-Real-IP $remote_addr;\n"
        "        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n"
        "        proxy_set_header X-Forwarded-Proto https;\n"
        f"        proxy_connect_timeout {DEFAULT_PROXY_CONNECT_TIMEOUT};\n"
        f"        proxy_read_timeout {DEFAULT_PROXY_READ_TIMEOUT};\n"
        "    }\n"
        "}\n"
    )


def _render_hsts_header(spec: NginxServerBlockSpec) -> str:
    return (
        f'    add_header Strict-Transport-Security '
        f'"max-age={spec.hsts_max_age}; includeSubDomains" always;\n'
    )


def _capture_listen(raw_line: str, listens: list[str]) -> bool:
    match = _LISTEN_DIRECTIVE.match(raw_line)
    if match is None:
        return False
    listens.append(match.group(1).strip())
    return True


def _capture_server_names(raw_line: str, server_names: list[str]) -> bool:
    match = _SERVER_NAME_DIRECTIVE.match(raw_line)
    if match is None:
        return False
    server_names.extend(match.group(1).split())
    return True


def _match_value(pattern: re.Pattern[str], raw_line: str) -> str | None:
    match = pattern.match(raw_line)
    if match is None:
        return None
    return match.group(1)


def _validate_spec(spec: NginxServerBlockSpec) -> None:
    _validate_apex_domain(spec.apex_domain)
    _validate_dns_name(spec.hostname, label="hostname")
    assert_hostname_within_apex(spec.apex_domain, spec.hostname)
    _validate_cert_path(spec.fullchain_path, label="fullchain_path")
    _validate_cert_path(spec.privkey_path, label="privkey_path")
    _validate_upstream(spec.upstream)
    _validate_extra_server_names(spec)
    _validate_hsts(spec)


def _validate_extra_server_names(spec: NginxServerBlockSpec) -> None:
    names = spec.extra_server_names
    if not isinstance(names, Sequence) or isinstance(names, (str, bytes)):
        raise NginxConfigError("extra_server_names must be a sequence of strings")
    for name in names:
        _validate_dns_name(name, label="extra_server_names")
        assert_hostname_within_apex(spec.apex_domain, name)


def _validate_hsts(spec: NginxServerBlockSpec) -> None:
    if not isinstance(spec.enable_hsts, bool):
        raise NginxConfigError("enable_hsts must be a bool")
    if not isinstance(spec.hsts_max_age, int) or isinstance(spec.hsts_max_age, bool):
        raise NginxConfigError("hsts_max_age must be an int")
    if spec.hsts_max_age < 0:
        raise NginxConfigError(f"hsts_max_age must be non-negative: {spec.hsts_max_age}")


def _validate_apex_domain(apex: object) -> None:
    if not isinstance(apex, str) or not apex:
        raise NginxConfigError("apex_domain must be a non-empty string")
    if apex.startswith("*."):
        raise NginxConfigError("apex_domain must not itself be a wildcard")
    labels = apex.split(".")
    if len(labels) < 2:
        raise NginxConfigError(f"apex_domain must have at least 2 labels: {apex!r}")
    for label in labels:
        if not _HOSTNAME_LABEL.match(label):
            raise NginxConfigError(f"invalid DNS label in apex_domain: {label!r}")


def _validate_dns_name(name: object, label: str) -> None:
    if not isinstance(name, str) or not name:
        raise NginxConfigError(f"{label} must be a non-empty string")
    if name.startswith("*."):
        raise NginxConfigError(f"{label} must not be a wildcard literal: {name!r}")
    for part in name.split("."):
        if not _HOSTNAME_LABEL.match(part):
            raise NginxConfigError(f"invalid DNS label in {label}: {part!r}")


def _validate_cert_path(value: object, label: str) -> None:
    if not isinstance(value, Path):
        raise NginxConfigError(f"{label} must be a pathlib.Path")
    text = str(value)
    if ";" in text or "\n" in text or " " in text:
        raise NginxConfigError(f"{label} contains illegal characters: {value!r}")
    if not value.is_absolute():
        raise NginxConfigError(f"{label} must be an absolute path: {value}")


def _validate_upstream(upstream: object) -> None:
    if not isinstance(upstream, str) or not upstream:
        raise NginxConfigError("upstream must be a non-empty string")
    if any(ch in upstream for ch in (" ", ";", "\n", "{", "}")):
        raise NginxConfigError(f"upstream contains illegal characters: {upstream!r}")
    if ":" not in upstream:
        raise NginxConfigError(f"upstream must be host:port, got {upstream!r}")
    host, _, port_str = upstream.rpartition(":")
    if not host or not port_str.isdigit():
        raise NginxConfigError(f"upstream must be host:port with numeric port: {upstream!r}")
    port = int(port_str)
    if not 1 <= port <= 65535:
        raise NginxConfigError(f"upstream port out of range: {upstream!r}")
