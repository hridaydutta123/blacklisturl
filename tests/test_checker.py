from __future__ import annotations

import io
from pathlib import Path

import pytest
import requests

from blacklisturl.checker import Checker, parse_lines, read_inputs
from blacklisturl.services.base import (
    Report,
    Service,
    ServiceError,
    Verdict,
)
from conftest import LISTED, FakeAdapter, make_http

SHORT = "https://short.example/abc"
TARGET = "http://target.example/landing"


def listing(kind: str = "always") -> Service:
    class Lister(Service):
        name = "lister"

        def check(self, urls):  # type: ignore[no-untyped-def]
            if kind == "raise":
                raise ServiceError("lister", "quota exceeded")
            if kind == "report":
                return [ServiceError("lister", "bad key")]
            return [
                Verdict("lister", u == LISTED, "listed" if u == LISTED else "not listed")
                for u in urls
            ]

    return Lister()


def test_invalid_input_is_reported_not_raised() -> None:
    (report,) = Checker().check(["nonsense"])
    assert "input" in report.errors and report.canonical == "" and not report.flagged


def test_clean_verdict_kept_once_per_source() -> None:
    (report,) = Checker(lists=[listing()]).check(["https://example.com/"])
    assert [v.detail for v in report.verdicts] == ["not listed"]


def test_flagged_wins_over_clean_for_same_source() -> None:
    (report,) = Checker(lists=[listing()]).check([LISTED])
    assert report.flagged and [v.detail for v in report.verdicts] == ["listed"]


def test_source_exceptions_become_errors() -> None:
    (report,) = Checker(lists=[listing("raise")]).check([LISTED])
    assert report.errors == {"lister": "quota exceeded"} and not report.verdicts
    (report,) = Checker(lists=[listing("report")]).check([LISTED])
    assert report.errors == {"lister": "bad key"}


def test_sources_are_consulted_in_order() -> None:
    http, adapter = make_http(
        [
            ("short.example", lambda r: (302, b"", {"Location": TARGET})),
            ("target.example", lambda r: (200, b"", {})),
        ]
    )
    report = Checker(lists=[listing()], http=http, follow_redirects=True).check([SHORT])[0]
    assert report.hops == [SHORT, TARGET]
    assert [(c.method, c.url) for c in adapter.calls] == [("GET", SHORT), ("GET", TARGET)]


def test_redirect_target_is_checked() -> None:
    http, _ = make_http(
        [
            ("short.example", lambda r: (302, b"", {"Location": LISTED})),
            ("sinduscongoias", lambda r: (200, b"", {})),
        ]
    )
    report = Checker(lists=[listing()], http=http, follow_redirects=True).check([SHORT])[0]
    assert report.flagged and report.hops == [SHORT, LISTED]


def test_redirect_failure_keeps_input() -> None:
    http, _ = make_http([])
    report = Checker(lists=[listing()], http=http, follow_redirects=True).check(
        ["https://short.example/x"]
    )[0]
    assert "redirects" in report.errors and report.hops == []


def test_no_redirects_unless_requested() -> None:
    http, adapter = make_http([("short.example", lambda r: (302, b"", {"Location": LISTED}))])
    report = Checker(lists=[listing()], http=http).check([SHORT])[0]
    assert adapter.calls == [] and not report.flagged and report.hops == []


def test_report_helpers() -> None:
    report = Report(
        "u", verdicts=[Verdict("a", True, "x", ("phishing",)), Verdict("b", False, "y")]
    )
    assert report.flagged and report.categories == ["phishing"]
    data = report.to_dict()
    assert data["verdicts"][0]["categories"] == ["phishing"] and "errors" not in data
    report.errors["a"] = "boom"
    assert report.to_dict()["errors"] == {"a": "boom"}


def test_parse_lines() -> None:
    text = "user\thttps://a.example\n# c\n\nhttps://b.example\n   \n"
    assert parse_lines(text) == ["https://a.example", "https://b.example"]


def test_read_inputs(tmp_path: Path) -> None:
    path = tmp_path / "urls.txt"
    path.write_text("x\thttps://a.example\nhttps://b.example\n")
    stdin = io.StringIO("https://c.example\n")
    urls = read_inputs([" https://arg.example "], [str(path), "-"], stdin)
    assert urls == [
        "https://arg.example",
        "https://a.example",
        "https://b.example",
        "https://c.example",
    ]


def test_fake_adapter_requires_route() -> None:
    adapter = FakeAdapter([])
    with pytest.raises(requests.ConnectionError):
        adapter.send(requests.Request("GET", "https://x/").prepare())
