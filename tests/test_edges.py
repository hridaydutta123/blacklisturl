from __future__ import annotations

from pathlib import Path

import pytest

from blacklisturl.blocklist import Blocklist, OpenPhish
from blacklisturl.checker import Checker
from blacklisturl.config import Keys, default_config_path, load_keys
from blacklisturl.normalize import InvalidURL, canonicalize, host_of, match_key
from blacklisturl.services import urlhaus
from blacklisturl.services.base import (
    Http,
    OfflineError,
    Report,
    ServiceError,
    Verdict,
    error_json,
    json_text,
)
from conftest import make_http


def test_bad_port_and_ipv6_and_idna_fallback() -> None:
    with pytest.raises(InvalidURL, match="port"):
        canonicalize("http://example.com:notaport/")
    assert host_of("http://example.com:70000/") == "example.com"
    assert canonicalize("http://[::1]:8080/x") == "http://[::1]:8080/x"
    assert canonicalize("http://[::1]/x") == "http://[::1]/x"
    assert host_of("http://xn--a-ecp.ru/") == "xn--a-ecp.ru"
    assert match_key("http://h/p") == "h/p"
    with pytest.raises(InvalidURL):
        match_key("nope")


def test_error_json_shapes() -> None:
    assert error_json({"error": {"message": "m"}}) == "m"
    assert error_json({"error": {"code": "AuthRequired"}}) == "AuthRequired"
    assert error_json({"error": "Unauthorized"}) == "Unauthorized"
    assert error_json({"query_status": "no_results"}) == "query_status=no_results"
    assert error_json("<html>") is None
    assert len(json_text({"b": 1, "a": "x" * 400})) == 300


def test_config_paths(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.delenv("BLACKLISTURL_CONFIG", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    assert default_config_path() == tmp_path / "blacklisturl" / "config.toml"
    monkeypatch.setenv("BLACKLISTURL_CONFIG", "/x/y.toml")
    assert default_config_path() == Path("/x/y.toml")


def test_toml_sections_are_optional(tmp_path) -> None:  # type: ignore[no-untyped-def]
    cfg = tmp_path / "c.toml"
    cfg.write_text('[safebrowsing]\nother = 1\n[virustotal]\nkey = 5\n[urlhaus]\nkey = ""\n')
    assert load_keys(cfg, env={}, cwd=tmp_path) == Keys()


def test_legacy_file_tolerates_junk(tmp_path) -> None:  # type: ignore[no-untyped-def]
    (tmp_path / "apikeys.txt").write_text(
        "[Other]\nx = 1\n[API Keys]\nvirustotal_api_key = v # note\n"
    )
    keys = load_keys(tmp_path / "none.toml", env={}, cwd=tmp_path)
    assert keys == Keys(virustotal="v")
    (tmp_path / "apikeys.txt").write_text("not ini [ at all")
    assert load_keys(tmp_path / "none.toml", env={}, cwd=tmp_path) == Keys()


def test_source_raising_offline_error(http: Http) -> None:
    class Boom:
        name = "boom"

        def check(self, urls):  # type: ignore[no-untyped-def]
            raise OfflineError("socket closed")

    report = Checker(lists=[Boom()]).check(["https://a.example"])[0]  # type: ignore[list-item]
    assert report.errors == {"boom": "network error: socket closed"}


def test_feed_readback_failure(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("BLACKLISTURL_CACHE", str(tmp_path))
    http, _ = make_http([("openphish.com", lambda r: (200, "https://a.example\n", {}))])
    feed = OpenPhish()
    monkeypatch.setattr(feed, "load", lambda force=False: False)
    with pytest.raises(ServiceError, match="read back"):
        feed.refresh(http)


def test_unreadable_cache(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("BLACKLISTURL_CACHE", str(tmp_path))
    feed = OpenPhish()
    feed.path.mkdir(parents=True)
    assert feed.age is None and not feed.load(force=True)


def test_add_hosts_skips_bad_entries() -> None:
    bl = Blocklist(name="t")
    bl.add_hosts(["good.example", "", "http://bad.example/x", "other.example"])
    assert bl.hosts == {"good.example", "bad.example", "other.example"}
    bl.add_hosts(["https://also.example/path", "..."])
    assert bl.hosts == {"good.example", "bad.example", "other.example", "also.example"}


def test_urlhaus_unexpected_body(http: Http) -> None:
    h, _ = make_http([("urlhaus", lambda r: (200, "not json", {}))])
    assert urlhaus.UrlHaus(h, "k").check(["https://a.example"])[0] == Verdict(
        "urlhaus", False, "no match"
    )


def test_report_defaults() -> None:
    report = Report("u")
    assert not report.flagged and report.categories == [] and "errors" not in report.to_dict()
