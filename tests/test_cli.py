from __future__ import annotations

import contextlib
import io
import json
import sys
import unittest.mock
from pathlib import Path

import pytest

from blacklisturl import cli
from conftest import DEFACED_HOST, LISTED, make_http

CLEAN = "https://example.com/clean"


@pytest.fixture(autouse=True)
def isolate(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("BLACKLISTURL_CONFIG", str(tmp_path / "config.toml"))
    monkeypatch.setenv("BLACKLISTURL_CACHE", str(tmp_path / "cache"))
    for var in (
        "BLACKLISTURL_GOOGLE_SAFE_BROWSING_KEY",
        "BLACKLISTURL_VIRUSTOTAL_KEY",
        "BLACKLISTURL_URLHAUS_KEY",
    ):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def cached_feed(isolate: None) -> None:
    from blacklisturl.blocklist import OpenPhish

    feed = OpenPhish()
    feed.path.parent.mkdir(parents=True)
    feed.path.write_text("https://phish.example/login\n")
    feed.load(force=True)


def run(args: list[str], stdin: str = "") -> tuple[int, str, str]:
    """Invoke the CLI with captured streams; returns (exit code, stdout, stderr)."""
    out, err = io.StringIO(), io.StringIO()
    with (
        contextlib.redirect_stdout(out),
        contextlib.redirect_stderr(err),
        unittest.mock.patch.object(sys, "stdin", io.StringIO(stdin)),
    ):
        code = cli.main(args)
    return code, out.getvalue(), err.getvalue()


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0 and "blacklisturl" in capsys.readouterr().out


def test_listed_exit_1() -> None:
    code, out, _ = run(["check", "--offline", LISTED, CLEAN])
    assert code == 1 and "LISTED" in out and "clean" in out


def test_clean_exit_0() -> None:
    code, out, _ = run(["check", "--offline", CLEAN])
    assert code == 0 and "clean" in out and "\033[" not in out


def test_quiet_only_prints_flagged() -> None:
    code, out, _ = run(["check", "--offline", "-q", LISTED, CLEAN])
    assert code == 1 and CLEAN not in out


def test_invalid_inputs_exit_2() -> None:
    code, _, err = run(["check", "--offline", "nonsense"])
    assert code == 2 and "not valid" in err


def test_mixed_inputs_still_use_listing_result() -> None:
    code, _, err = run(["check", "--offline", "nonsense", LISTED])
    assert code == 1 and "1 input(s)" in err


def test_no_urls_exit_2() -> None:
    code, _, err = run(["check", "--offline"])
    assert code == 2 and "no URLs" in err


def test_unknown_source_exit_2() -> None:
    code, _, err = run(["check", "--offline", "--sources", "bogus", CLEAN])
    assert code == 2 and "unknown source" in err


def test_sources_subset() -> None:
    code, out, _ = run(["check", "--offline", "--sources", "local", "--no-local", CLEAN])
    assert code == 0 and out.splitlines()[2].strip().endswith("clean")  # no source consulted


def test_json_and_csv_and_output_file(tmp_path: Path) -> None:
    code, out, _ = run(["check", "--offline", "--format", "json", LISTED])
    data = json.loads(out)
    assert code == 1 and data["flagged"] and data["results"][0]["categories"] == ["defacement"]
    code, out, _ = run(["check", "--offline", "--format", "csv", LISTED])
    assert code == 1 and out.splitlines()[1].endswith(",LISTED,local,defacement,,")
    target = tmp_path / "report.json"
    run(["check", "--offline", "--format", "json", "-o", str(target), LISTED])
    assert json.loads(target.read_text())["checked"] == 1


def test_stdin_and_tab_files(tmp_path: Path) -> None:
    path = tmp_path / "urls.txt"
    path.write_text(f"user\t{LISTED}\n#{CLEAN}\n")
    code, out, _ = run(["check", "--offline", "-f", str(path), "-f", "-"], stdin=CLEAN + "\n")
    assert code == 1 and LISTED in out and CLEAN in out


def test_missing_list_file_exit_2() -> None:
    code, _, err = run(["check", "--offline", "--list", "nope.txt", CLEAN])
    assert code == 2 and "cannot read list" in err


def test_extra_list(tmp_path: Path) -> None:
    extra = tmp_path / "extra.txt"
    extra.write_text(CLEAN + "\n")
    code, out, _ = run(["check", "--offline", "--no-local", "--list", str(extra), CLEAN])
    assert code == 1 and "list:extra.txt: listed URL listed" in out


def test_offline_ignores_missing_feed(cached_feed: None) -> None:
    code, out, _ = run(["check", "--offline", CLEAN])
    assert code == 0 and "openphish: not listed" in out


def test_stale_feed_note() -> None:
    code, _, err = run(["check", "--sources", "openphish", CLEAN])
    assert code == 0 and "blacklisturl update" in err


def test_services_report_configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BLACKLISTURL_URLHAUS_KEY", "k")
    code, out, _ = run(["services"])
    assert code == 0 and "urlhaus" in out and "no key" in out and out.count("ready") == 3


def test_services_without_keys_prints_config_path() -> None:
    code, out, _ = run(["services"])
    assert code == 0 and "config.toml" in out and "BLACKLISTURL_URLHAUS_KEY" in out


def test_info(cached_feed: None) -> None:
    code, out, _ = run(["info"])
    assert code == 0 and "135,0" in out and "openphish feed    : 1 URLs" in out
    code, out, _ = run(["info", "--json"])
    assert code == 0 and json.loads(out)["openphish"]["urls"] == 1


def test_update(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    http, adapter = make_http([("openphish.com", lambda r: (200, "https://a.example\n", {}))])
    monkeypatch.setattr(cli, "make_session", lambda: http.session)
    code, out, _ = run(["update"])
    assert code == 0 and "updated openphish: 1 URLs" in out
    assert (tmp_path / "cache" / "openphish.txt").exists() and len(adapter.calls) == 1


def test_update_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    http, _ = make_http([("openphish.com", lambda r: (500, "down", {}))])
    monkeypatch.setattr(cli, "make_session", lambda: http.session)
    code, _, err = run(["update"])
    assert code == 2 and "HTTP 500" in err


def test_online_service_error_is_reported_not_fatal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BLACKLISTURL_URLHAUS_KEY", "wrong")
    http, _ = make_http([("urlhaus", lambda r: (401, {"error": "Unauthorized"}, {}))])
    monkeypatch.setattr(cli, "make_session", lambda: http.session)
    code, out, _ = run(["check", "--sources", "local,urlhaus", CLEAN])
    assert code == 0 and "urlhaus: error: Unauthorized" in out


def test_defaced_host_flagged_without_exact_url() -> None:
    code, out, _ = run(["check", "--offline", DEFACED_HOST])
    assert code == 1 and "host listed (defacement)" in out


def test_http_default_session() -> None:
    session = cli.make_session()
    assert "blacklisturl" in session.headers["User-Agent"]
