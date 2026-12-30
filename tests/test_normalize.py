from __future__ import annotations

import pytest

from blacklisturl.normalize import InvalidURL, canonicalize, host_of, match_key


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("HTTP://Example.COM:80/a", "http://example.com/a"),
        ("https://example.com:443", "https://example.com/"),
        ("https://example.com/#frag", "https://example.com/"),
        ("https://example.com/p?id=3", "https://example.com/p?id=3"),
        ("https://example.com/p?b=2&a=1", "https://example.com/p?a=1&b=2"),
        ("https://example.com/p?a=1&utm_source=x&fbclid=zzz", "https://example.com/p?a=1"),
        ("https://example.com/p?a=1&utm_source=x", "https://example.com/p?a=1"),
        ("  https://example.com/p  ", "https://example.com/p"),
        ("https://EXAMPLE.com./p", "https://example.com/p"),
        ("https://bücher.example/p", "https://xn--bcher-kva.example/p"),
        ("https://example.com/a b", "https://example.com/a%20b"),
        ("https://example.com/%2Fsafe", "https://example.com/%2Fsafe"),
        ("https://example.com/p?", "https://example.com/p"),
    ],
)
def test_canonicalize(raw: str, expected: str) -> None:
    assert canonicalize(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["", "   ", "example.com", "ftp://example.com/x", "mailto:a@b.c", "http://", "http://:80/x"],
)
def test_rejects_non_http_urls(raw: str) -> None:
    with pytest.raises(InvalidURL):
        canonicalize(raw)


def test_path_is_preserved_verbatim() -> None:
    assert canonicalize("http://h/p?q=~#f") == "http://h/p?q=~"
    assert canonicalize("http://h/a%41") == "http://h/a%41"


def test_match_key_is_scheme_independent() -> None:
    assert match_key("http://a.example/x?y=1") == match_key("HTTPS://A.example:443/x?y=1")
    assert match_key("http://a.example/x") == "a.example/x"


def test_host_of() -> None:
    assert host_of("http://User:Pw@Example.com:8443/x") == "example.com"
    assert host_of("http://[::1]:80/") == "::1"
    with pytest.raises(InvalidURL):
        host_of("http:///nohost")
