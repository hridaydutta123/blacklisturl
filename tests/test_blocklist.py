from __future__ import annotations

import os
from pathlib import Path

import pytest

from blacklisturl.blocklist import (
    Blocklist,
    OpenPhish,
    cache_dir,
    refresh_feeds,
)
from blacklisturl.services.base import ServiceError
from conftest import DEFACED_HOST, LISTED, LISTED_PHISH, HttpPair

CORPUS = Path(__file__).resolve().parent.parent / "data" / "HiddenFraudulentURLs.csv"
FEED_ROUTE = ("openphish.com", lambda r: (200, "https://a.example\nhttps://b.example\n", {}))


def test_bundled_matches_exact_urls(local: Blocklist) -> None:
    assert local.lookup(LISTED).flagged
    assert local.lookup(LISTED).categories == ("defacement",)
    assert local.lookup(LISTED_PHISH).categories == ("phishing",)


def test_bundled_is_scheme_and_case_insensitive(local: Blocklist) -> None:
    url = "HTTPS://WWW.SINDUSCONGOIAS.COM.BR/index.html?utm_source=x"
    assert local.lookup(url).flagged


def test_bundled_host_entries(local: Blocklist) -> None:
    verdict = local.lookup(DEFACED_HOST)
    assert verdict.flagged and verdict.categories == ("defacement",)


def test_shared_hosts_are_not_whole_site_entries(local: Blocklist) -> None:
    assert "pastehtml.com" not in local.hosts
    assert not local.lookup("http://pastehtml.com/help").flagged


def test_clean_urls(local: Blocklist) -> None:
    verdict = local.lookup("https://example.com/some/page")
    assert not verdict.flagged and verdict.detail == "not listed"


def test_invalid_url_is_not_a_crash(local: Blocklist) -> None:
    verdict = local.lookup("nonsense")
    assert not verdict.flagged and "invalid" in verdict.detail


def test_from_file_skips_comments_and_bad_lines(tmp_path: Path) -> None:
    path = tmp_path / "mine.txt"
    path.write_text("# comment\nhttps://bad.example/\n\nnot a url\nhttp://other.example/x\n")
    mine = Blocklist.from_file(path)
    assert mine.name == "list:mine.txt"
    assert len(mine) == 2
    assert mine.lookup("https://bad.example/").flagged


def test_add_dedupes_by_match_key() -> None:
    bl = Blocklist(["http://a.example/x?b=2&a=1", "https://A.example:443/x?a=1&b=2"], name="t")
    assert list(bl.urls) == ["a.example/x?a=1&b=2"]


def test_feed_refresh_and_cache(http: HttpPair, cache: Path) -> None:
    h, adapter = http
    adapter.routes.append(FEED_ROUTE)
    feed = OpenPhish()
    assert not feed.load()
    assert feed.refresh(h) == 2
    assert feed.fresh and feed.lookup("https://a.example").flagged
    assert feed.lookup("https://a.example").categories == ("phishing",)
    assert (cache / "cache" / "openphish.txt").exists()


def test_stale_feed_is_not_loaded(http: HttpPair, cache: Path) -> None:
    h, adapter = http
    adapter.routes.append(FEED_ROUTE)
    feed = OpenPhish()
    feed.refresh(h)
    old = feed.path.stat().st_mtime - OpenPhish.max_age - 10
    os.utime(feed.path, (old, old))
    assert not feed.fresh and not feed.load()
    assert feed.load(force=True)


def test_refresh_reports_failures(http: HttpPair) -> None:
    _, adapter = http
    adapter.routes.append(("openphish.com", lambda r: (503, "down", {})))
    name, count, error = refresh_feeds(http[0])[0]
    assert (name, count) == ("openphish", 0)
    assert error and "503" in error


def test_rejects_feed_that_is_not_a_url_list(http: HttpPair) -> None:
    _, adapter = http
    adapter.routes.append(("openphish.com", lambda r: (200, "<html>blocked</html>", {})))
    with pytest.raises(ServiceError, match="does not look like"):
        OpenPhish().refresh(http[0])


def test_cache_dir_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BLACKLISTURL_CACHE", "/tmp/x-cache")
    assert cache_dir() == Path("/tmp/x-cache")


def test_service_error_str() -> None:
    assert str(ServiceError("x", "boom")) == "x: boom"


def test_real_corpus_sample_is_listed(local: Blocklist) -> None:
    rows = [r.split(";")[0] for r in CORPUS.read_text().splitlines()[1:3000]]
    hits = sum(local.lookup(url).flagged for url in rows)
    assert hits > 2900
