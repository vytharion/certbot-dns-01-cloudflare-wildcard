from __future__ import annotations

import os
import stat
from pathlib import Path

from .token import validate_token_format

CREDENTIALS_FILE_MODE = 0o600
CREDENTIALS_HEADER_COMMENT = (
    "# Cloudflare API token used by certbot's DNS-01 authenticator.\n"
    "# This file MUST be chmod 600 so only the certbot user can read it.\n"
)
CREDENTIALS_TOKEN_KEY = "dns_cloudflare_api_token"


class CredentialsError(ValueError):
    pass


def build_cloudflare_ini(api_token: str) -> str:
    validate_token_format(api_token)
    return f"{CREDENTIALS_HEADER_COMMENT}{CREDENTIALS_TOKEN_KEY} = {api_token}\n"


def write_credentials_file(path: Path, api_token: str) -> Path:
    target = Path(path)
    content = build_cloudflare_ini(api_token)
    _ensure_parent_dir(target)
    _write_then_chmod(target, content)
    return target


def verify_credentials_file_locked(path: Path) -> None:
    target = Path(path)
    if not target.exists():
        raise CredentialsError(f"credentials file does not exist: {target}")
    if not target.is_file():
        raise CredentialsError(f"credentials path is not a regular file: {target}")
    mode = stat.S_IMODE(target.stat().st_mode)
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise CredentialsError(
            f"credentials file is group/other-readable (mode {oct(mode)}); expected 0o600"
        )


def parse_credentials_file(path: Path) -> str:
    target = Path(path)
    if not target.exists():
        raise CredentialsError(f"credentials file does not exist: {target}")
    for raw_line in target.read_text().splitlines():
        token = _extract_token_from_line(raw_line)
        if token is not None:
            return token
    raise CredentialsError(
        f"credentials file missing '{CREDENTIALS_TOKEN_KEY}' key: {target}"
    )


def _extract_token_from_line(raw_line: str) -> str | None:
    line = raw_line.strip()
    if not line or line.startswith("#"):
        return None
    if "=" not in line:
        return None
    key, _, value = line.partition("=")
    if key.strip() != CREDENTIALS_TOKEN_KEY:
        return None
    return value.strip()


def _ensure_parent_dir(target: Path) -> None:
    parent = target.parent
    if parent and not parent.exists():
        parent.mkdir(parents=True, exist_ok=True)


def _write_then_chmod(target: Path, content: str) -> None:
    target.write_text(content)
    os.chmod(target, CREDENTIALS_FILE_MODE)
