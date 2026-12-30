"""API key discovery.

Precedence (highest first):

1. Environment: ``BLACKLISTURL_GOOGLE_SAFE_BROWSING_KEY``,
   ``BLACKLISTURL_VIRUSTOTAL_KEY``, ``BLACKLISTURL_URLHAUS_KEY``.
2. TOML file at ``$BLACKLISTURL_CONFIG`` or ``~/.config/blacklisturl/config.toml``.
3. Legacy ``apikeys.txt`` (ConfigParser format) in the current directory —
   the format the original 2017 script used.
"""

from __future__ import annotations

import configparser
import os
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

LEGACY_FILE = "apikeys.txt"
LEGACY_NAMES = {
    "safebrowsing": "googlesafebrowsing_api_key",
    "virustotal": "virustotal_api_key",
    "urlhaus": "urlhaus_api_key",
}
ENV_VARS = {
    "safebrowsing": "BLACKLISTURL_GOOGLE_SAFE_BROWSING_KEY",
    "virustotal": "BLACKLISTURL_VIRUSTOTAL_KEY",
    "urlhaus": "BLACKLISTURL_URLHAUS_KEY",
}
SERVICES = ("safebrowsing", "virustotal", "urlhaus")
CONFIG_DOC = """\
# blacklisturl API keys. Copy a section, fill in key = "...". Leave unused keys empty.
# Environment variables with the same keys override this file; see `blacklisturl services`.

[safebrowsing]
key = ""   # Google Cloud console > APIs & Services > Credentials (Safe Browsing API)

[virustotal]
key = ""   # https://www.virustotal.com/gui/my-apikey (free tier works)

[urlhaus]
key = ""   # https://urlhaus.abuse.ch/api/ (free account)
"""


@dataclass(frozen=True)
class Keys:
    safebrowsing: str | None = None
    virustotal: str | None = None
    urlhaus: str | None = None

    def as_dict(self) -> dict[str, str | None]:
        return {name: getattr(self, name) for name in SERVICES}

    def any_configured(self) -> bool:
        return any(self.as_dict().values())


def default_config_path(env: Mapping[str, str] | None = None) -> Path:
    env = os.environ if env is None else env
    if env.get("BLACKLISTURL_CONFIG"):
        return Path(env["BLACKLISTURL_CONFIG"])
    xdg = env.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(xdg) / "blacklisturl" / "config.toml"


def _merge(target: dict[str, str | None], name: str, value: object) -> None:
    """Record *value* unless it is blank, mistyped, or a template placeholder.

    Sources are visited lowest precedence first, so a later real value wins.
    """
    if not isinstance(value, str):
        return
    value = value.strip()
    if value not in {"", "...", "<API-Key>"}:
        target[name] = value


def _load_toml(path: Path, found: dict[str, str | None]) -> None:
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError):
        return
    for name in SERVICES:
        section = data.get(name)
        if isinstance(section, Mapping):
            _merge(found, name, section.get("key"))


def _load_legacy(path: Path, found: dict[str, str | None]) -> None:
    parser = configparser.ConfigParser()
    try:
        if not parser.read(path, encoding="utf-8"):
            return
    except configparser.Error:
        return
    section = "API Keys"
    if not parser.has_section(section):
        return
    for name, option in LEGACY_NAMES.items():
        if parser.has_option(section, option):
            value = parser.get(section, option, raw=True)
            _merge(found, name, value.split("#", 1)[0])


def load_keys(
    config_file: Path | None = None,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
) -> Keys:
    found: dict[str, str | None] = dict.fromkeys(SERVICES)
    cwd = Path.cwd() if cwd is None else cwd
    legacy = cwd / LEGACY_FILE
    if legacy.is_file():
        _load_legacy(legacy, found)
    path = config_file or default_config_path(env)
    if path.is_file():
        _load_toml(path, found)
    environ = os.environ if env is None else env
    for name, var in ENV_VARS.items():
        _merge(found, name, environ.get(var))
    return Keys(**found)


def config_path_written() -> Path | None:
    """Create ``~/.config/blacklisturl/config.toml`` if absent; return its path."""
    path = default_config_path()
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(CONFIG_DOC, encoding="utf-8")
        path.chmod(0o600)
    return path
