import os
import stat
from pathlib import Path

import pytest

from cfwild.credentials import (
    CREDENTIALS_FILE_MODE,
    CREDENTIALS_TOKEN_KEY,
    CredentialsError,
    build_cloudflare_ini,
    parse_credentials_file,
    verify_credentials_file_locked,
    write_credentials_file,
)
from cfwild.token import TokenSpecError

VALID_TOKEN = "a" * 40
OTHER_VALID_TOKEN = "b" * 20 + "_-" + "c" * 18


def test_build_cloudflare_ini_emits_expected_key_value():
    ini = build_cloudflare_ini(VALID_TOKEN)
    assert f"{CREDENTIALS_TOKEN_KEY} = {VALID_TOKEN}" in ini


def test_build_cloudflare_ini_starts_with_comment_header():
    ini = build_cloudflare_ini(VALID_TOKEN)
    assert ini.lstrip().startswith("#")


def test_build_cloudflare_ini_rejects_short_token():
    with pytest.raises(TokenSpecError):
        build_cloudflare_ini("a" * 39)


def test_build_cloudflare_ini_rejects_non_string_token():
    with pytest.raises(TokenSpecError):
        build_cloudflare_ini(None)


def test_write_credentials_file_creates_file_with_token(tmp_path: Path):
    target = tmp_path / "cloudflare.ini"
    write_credentials_file(target, VALID_TOKEN)
    assert target.exists()
    assert VALID_TOKEN in target.read_text()


def test_write_credentials_file_sets_mode_0600(tmp_path: Path):
    target = tmp_path / "cloudflare.ini"
    write_credentials_file(target, VALID_TOKEN)
    mode = stat.S_IMODE(target.stat().st_mode)
    assert mode == CREDENTIALS_FILE_MODE


def test_write_credentials_file_creates_missing_parent_dirs(tmp_path: Path):
    target = tmp_path / "letsencrypt" / "secrets" / "cloudflare.ini"
    write_credentials_file(target, VALID_TOKEN)
    assert target.exists()


def test_write_credentials_file_overwrites_existing(tmp_path: Path):
    target = tmp_path / "cloudflare.ini"
    write_credentials_file(target, VALID_TOKEN)
    write_credentials_file(target, OTHER_VALID_TOKEN)
    content = target.read_text()
    assert OTHER_VALID_TOKEN in content
    assert VALID_TOKEN not in content


def test_write_credentials_file_rejects_bad_token(tmp_path: Path):
    target = tmp_path / "cloudflare.ini"
    with pytest.raises(TokenSpecError):
        write_credentials_file(target, "not-a-valid-token")
    assert not target.exists()


def test_verify_credentials_file_locked_accepts_mode_0600(tmp_path: Path):
    target = tmp_path / "cloudflare.ini"
    write_credentials_file(target, VALID_TOKEN)
    verify_credentials_file_locked(target)


def test_verify_credentials_file_locked_rejects_group_readable(tmp_path: Path):
    target = tmp_path / "cloudflare.ini"
    write_credentials_file(target, VALID_TOKEN)
    os.chmod(target, 0o640)
    with pytest.raises(CredentialsError, match="group/other"):
        verify_credentials_file_locked(target)


def test_verify_credentials_file_locked_rejects_world_readable(tmp_path: Path):
    target = tmp_path / "cloudflare.ini"
    write_credentials_file(target, VALID_TOKEN)
    os.chmod(target, 0o604)
    with pytest.raises(CredentialsError, match="group/other"):
        verify_credentials_file_locked(target)


def test_verify_credentials_file_locked_rejects_missing_file(tmp_path: Path):
    target = tmp_path / "missing.ini"
    with pytest.raises(CredentialsError, match="does not exist"):
        verify_credentials_file_locked(target)


def test_verify_credentials_file_locked_rejects_directory(tmp_path: Path):
    with pytest.raises(CredentialsError, match="not a regular file"):
        verify_credentials_file_locked(tmp_path)


def test_parse_credentials_file_returns_token(tmp_path: Path):
    target = tmp_path / "cloudflare.ini"
    write_credentials_file(target, VALID_TOKEN)
    assert parse_credentials_file(target) == VALID_TOKEN


def test_parse_credentials_file_ignores_comments(tmp_path: Path):
    target = tmp_path / "cloudflare.ini"
    target.write_text(
        "# top comment\n"
        "  # leading whitespace comment\n"
        f"{CREDENTIALS_TOKEN_KEY} = {VALID_TOKEN}\n"
    )
    assert parse_credentials_file(target) == VALID_TOKEN


def test_parse_credentials_file_rejects_missing_token_key(tmp_path: Path):
    target = tmp_path / "cloudflare.ini"
    target.write_text("# only a comment\n")
    with pytest.raises(CredentialsError, match=CREDENTIALS_TOKEN_KEY):
        parse_credentials_file(target)


def test_parse_credentials_file_rejects_missing_file(tmp_path: Path):
    with pytest.raises(CredentialsError, match="does not exist"):
        parse_credentials_file(tmp_path / "absent.ini")
