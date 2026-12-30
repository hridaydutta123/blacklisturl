from __future__ import annotations

import json
from urllib.parse import parse_qs

import pytest

from blacklisturl.services.base import Http, OfflineError, ServiceError, Verdict
from blacklisturl.services.safebrowsing import BATCH, SafeBrowsing
from blacklisturl.services.urlhaus import UrlHaus
from blacklisturl.services.virustotal import VirusTotal
from conftest import HttpPair, make_http

CLEAN = "https://example.com/clean"
BAD = "http://testsafebrowsing.appspot.com/s/malware.html"


def form_body(request: object) -> dict[str, str]:
    body = request.body.decode() if isinstance(request.body, bytes) else str(request.body)  # type: ignore[attr-defined]
    return {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()}


# ---------------------------------------------------------------- Safe Browsing


def test_safebrowsing_batch_and_labels() -> None:
    def handler(request: object) -> tuple[int, object, dict[str, str]]:
        payload = json.loads(request.body)
        urls = [e["url"] for e in payload["threatInfo"]["threatEntries"]]
        matches = [
            {"threatType": "SOCIAL_ENGINEERING", "threat": {"url": BAD}},
            {"threatType": "MALWARE", "threat": {"url": BAD}},
        ]
        return 200, {"matches": [m for m in matches if m["threat"]["url"] in urls]}, {}

    http, adapter = make_http([("threatMatches:find", handler)])
    sb = SafeBrowsing(http, "k")
    verdicts = sb.check([CLEAN, BAD])
    assert verdicts == [
        Verdict("safebrowsing", False, "no match", ()),
        Verdict("safebrowsing", True, "malware, phishing", ("malware", "phishing")),
    ]
    sent = json.loads(adapter.calls[0].body)
    assert sent["threatInfo"]["threatEntryTypes"] == ["URL"]
    assert "key=k" in adapter.calls[0].url


def test_safebrowsing_chunks_batches() -> None:
    http, adapter = make_http([("threatMatches:find", lambda r: (200, {}, {}))])
    urls = [f"https://example.com/{i}" for i in range(BATCH + 1)]
    assert all(isinstance(v, Verdict) for v in SafeBrowsing(http, "k").check(urls))
    assert len(adapter.calls) == 2


def test_safebrowsing_without_key() -> None:
    http, adapter = make_http([])
    results = SafeBrowsing(http, None).check([CLEAN])
    assert isinstance(results[0], ServiceError) and "no API key" in results[0].message
    assert adapter.calls == []


def test_safebrowsing_rejects_and_network_errors() -> None:
    denied = {"error": {"code": 403, "message": "Permission denied on the service."}}
    http, _ = make_http([("threatMatches", lambda r: (403, denied, {}))])
    results = SafeBrowsing(http, "bad").check([CLEAN])
    assert isinstance(results[0], ServiceError)
    assert results[0].message == "Permission denied on the service."

    http, _ = make_http([])
    results = SafeBrowsing(http, "k").check([CLEAN, BAD])
    assert all(isinstance(r, ServiceError) and "network error" in r.message for r in results)


# ----------------------------------------------------------------- VirusTotal


def test_virustotal_submit_poll_and_verdict() -> None:
    def submit(request: object) -> tuple[int, object, dict[str, str]]:
        assert request.headers["x-apikey"] == "vt"
        assert form_body(request) == {"url": BAD}
        return 200, {"data": {"id": "abc123"}}, {}

    polls = {"n": 0}

    def analysis(request: object) -> tuple[int, object, dict[str, str]]:
        polls["n"] += 1
        if polls["n"] == 1:
            return 200, {"data": {"attributes": {"status": "queued"}}}, {}
        return (
            200,
            {
                "data": {
                    "attributes": {
                        "status": "completed",
                        "stats": {
                            "malicious": 3,
                            "suspicious": 1,
                            "harmless": 60,
                            "undetected": 10,
                        },
                    }
                }
            },
            {},
        )

    http, _ = make_http([("/api/v3/urls", submit), ("/api/v3/analyses/", analysis)])
    vt = VirusTotal(http, "vt", poll=3, backoff=1)
    sleeps: list[float] = []
    vt._sleep = sleeps.append
    assert vt.check([BAD]) == [
        Verdict(
            "virustotal",
            True,
            "malicious=3, suspicious=1 of 74 engines",
            ("malicious", "suspicious"),
        )
    ]
    assert sleeps == [1.0]


def test_virustotal_clean_and_errors() -> None:
    done = {"data": {"attributes": {"status": "completed", "stats": {"harmless": 70}}}}
    http, _ = make_http(
        [
            ("/api/v3/urls", lambda r: (200, {"data": {"id": "x"}}, {})),
            ("/analyses/", lambda r: (200, done, {})),
        ]
    )
    vt = VirusTotal(http, "vt", backoff=0)
    assert vt.check([CLEAN]) == [
        Verdict("virustotal", False, "malicious=0, suspicious=0 of 70 engines", ())
    ]

    unauthorized = {
        "error": {"code": "AuthenticationRequiredError", "message": "X-Apikey header is missing"}
    }
    http, _ = make_http([("/api/v3/urls", lambda r: (401, unauthorized, {}))])
    result = vt.check([CLEAN])[0] if vt.__init__(http, "bad") is None else None
    assert isinstance(result, ServiceError) and "X-Apikey" in result.message


def test_virustotal_never_completes() -> None:
    queued = {"data": {"attributes": {"status": "queued"}}}
    http, _ = make_http(
        [
            ("/api/v3/urls", lambda r: (200, {"data": {"id": "x"}}, {})),
            ("/analyses/", lambda r: (200, queued, {})),
        ]
    )
    vt = VirusTotal(http, "vt", poll=1, backoff=0)
    result = vt.check([CLEAN])[0]
    assert isinstance(result, ServiceError) and "queued" in result.message


# -------------------------------------------------------------------- URLhaus


def test_urlhaus_match_and_miss() -> None:
    def lookup(request: object) -> tuple[int, object, dict[str, str]]:
        assert request.headers["Auth-Key"] == "uh"
        if "urlhaus-match" in form_body(request)["url"]:
            return (
                200,
                {
                    "query_status": "ok",
                    "url_status": "online",
                    "threat": "malware_download",
                    "tags": ["elf", "mirai"],
                },
                {},
            )
        return 200, {"query_status": "no_results"}, {}

    http, _ = make_http([("urlhaus-api.abuse.ch", lookup)])
    uh = UrlHaus(http, "uh")
    listed = "http://urlhaus-match.example/payload"
    assert uh.check([CLEAN, listed]) == [
        Verdict("urlhaus", False, "no match", ()),
        Verdict("urlhaus", True, "malware_download (online)", ("malware_download", "elf", "mirai")),
    ]


def test_urlhaus_requires_key() -> None:
    http, _ = make_http([("urlhaus", lambda r: (401, {"error": "Unauthorized"}, {}))])
    assert isinstance(UrlHaus(http, None).check([CLEAN])[0], ServiceError)
    result = UrlHaus(http, "wrong").check([CLEAN])[0]
    assert isinstance(result, ServiceError) and result.message == "Unauthorized"


def test_offline_error_is_transport_level() -> None:
    http, _ = make_http([])
    with pytest.raises(OfflineError):
        http.request("GET", "https://nowhere.example/")
    assert isinstance(UrlHaus(http, "k").check([CLEAN])[0], ServiceError)


def test_http_truncates_non_json_error_bodies() -> None:
    http, _ = make_http([("x", lambda r: (502, "<html>bad gateway</html>" + "y" * 500, {}))])
    status, body = http.request("GET", "https://x/")
    assert status == 502 and len(body) == 300


def test_pair_type() -> None:
    pair: HttpPair = make_http([])
    assert isinstance(pair[0], Http)
