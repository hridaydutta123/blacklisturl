from __future__ import annotations

import json

from blacklisturl.report import (
    CLEAN,
    ERROR,
    FLAGGED,
    render_csv,
    render_json,
    render_table,
    status_of,
)
from blacklisturl.services.base import Report, Verdict


def test_status() -> None:
    assert status_of(Report("u")) == CLEAN
    assert status_of(Report("u", verdicts=[Verdict("a", True)])) == FLAGGED
    assert status_of(Report("u", errors={"input": "bad"})) == ERROR
    assert status_of(Report("u", verdicts=[Verdict("a", False)], errors={"b": "x"})) == CLEAN


def test_table() -> None:
    reports = [
        Report(
            "https://a.example/x",
            canonical="https://a.example/x",
            host="a.example",
            verdicts=[Verdict("local", True, "phishing URL listed", ("phishing",))],
        ),
        Report(
            "https://b.example",
            verdicts=[Verdict("local", False, "not listed")],
            errors={"safebrowsing": "no API key configured"},
            hops=["https://b.example"],
        ),
    ]
    text = render_table(reports)
    lines = text.splitlines()
    assert lines[0].startswith("URL") and lines[1].startswith("----")
    assert "LISTED" in lines[2] and "local: phishing URL listed" in lines[2]
    assert "clean" in lines[3] and "local: not listed" in lines[3]
    assert "safebrowsing: error: no API key configured" in lines[4]
    assert lines[5].endswith("-> https://b.example")
    assert "\033[" not in text
    assert "\033[31;1mLISTED\033[0m" in render_table(reports, color=True)


def test_table_truncates_long_urls_and_errors() -> None:
    url = "https://a.example/" + "p" * 200
    report = Report(url, errors={"x": "e" * 500})
    line = render_table([report]).splitlines()[2]
    assert line.split("  ")[0].endswith("…") and len(line.split("  ")[0]) == 72
    assert "e" * 119 + "…" in render_table([report])


def test_json() -> None:
    report = Report(
        "https://a.example",
        canonical="https://a.example/",
        host="a.example",
        verdicts=[Verdict("local", True, "d", ("malware",))],
    )
    data = json.loads(render_json([report]))
    assert data == {
        "flagged": True,
        "checked": 1,
        "results": [
            {
                "url": "https://a.example",
                "canonical": "https://a.example/",
                "host": "a.example",
                "flagged": True,
                "categories": ["malware"],
                "verdicts": [
                    {"service": "local", "flagged": True, "detail": "d", "categories": ["malware"]}
                ],
            }
        ],
    }
    assert "\n" not in render_json([report], pretty=False)


def test_csv() -> None:
    report = Report(
        "https://a.example",
        canonical="c",
        host="a.example",
        verdicts=[Verdict("local", True, "d", ("malware",)), Verdict("x", False)],
        errors={"s": "m"},
        hops=["h"],
    )
    rows = render_csv([report]).splitlines()
    assert rows[0] == "url,canonical,host,status,sources,categories,errors,final_url"
    assert rows[1] == "https://a.example,c,a.example,LISTED,local,malware,s=m,h"
