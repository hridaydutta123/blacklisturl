"""Canonical URL form used for every lookup.

The goal is conservative: only rewrites that never change which resource is
addressed (scheme/host case, default ports, empty fragments, tracking
parameters, query-parameter order, stray whitespace).
"""

from __future__ import annotations

from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

DEFAULT_PORTS = {"http": 80, "https": 443}
ALLOWED_SCHEMES = ("http", "https")

TRACKING_PARAMS = frozenset(
    {
        "_ga",
        "_gl",
        "_gac",
        "ck_subscriber_id",
        "fbclid",
        "gclid",
        "hsCtaTracking",
        "igshid",
        "mc_cid",
        "mc_eid",
        "mkt_tok",
        "msclkid",
        "oly_anon_id",
        "oly_enc_id",
        "ref",
        "ref_src",
        "source",
        "spm",
        "utm_id",
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
        "vero_conv",
        "vero_id",
    }
)
_PATH_SAFE = "/;:@&=+$,-_.!~*'()%"
_QUERY_SAFE = "=&/?;:@+$,~*!()'%"


class InvalidURL(ValueError):
    """Raised when a string cannot be treated as an http(s) URL."""


def host_of(url: str) -> str:
    """Return the lowercased, IDNA-encoded host of *url*."""
    try:
        host = urlsplit(url.strip()).hostname or ""
    except ValueError as exc:
        raise InvalidURL(f"malformed host: {exc}") from exc
    host = host.rstrip(".").lower()
    if not host:
        raise InvalidURL("URL has no host")
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def canonicalize(url: str) -> str:
    """Return the canonical form of *url* (raises InvalidURL)."""
    raw = url.strip()
    if not raw:
        raise InvalidURL("empty URL")
    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise InvalidURL(
            "URL must start with http:// or https:// "
            f"(got {parts.scheme + '://' if parts.scheme else 'no scheme'})"
        )
    host = host_of(raw)
    try:
        port = parts.port
    except ValueError as exc:
        raise InvalidURL(f"malformed port: {exc}") from exc
    if ":" in host:  # bare IPv6 literal must be bracketed
        host = f"[{host}]"
    netloc = host if not port or port == DEFAULT_PORTS[scheme] else f"{host}:{port}"

    path = quote(parts.path, safe=_PATH_SAFE) or "/"
    query = [
        (k, v)
        for k, v in parse_qsl(parts.query, keep_blank_values=True)
        if k.lower() not in TRACKING_PARAMS
    ]
    query.sort()
    return urlunsplit((scheme, netloc, path, urlencode(query), ""))


def match_key(url: str) -> str:
    """Scheme-independent key for exact blocklist matching."""
    return canonicalize(url).split("://", 1)[1]
