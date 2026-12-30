"""abuse.ch URLhaus malicious-URL database (free auth key required)."""

from __future__ import annotations

from collections.abc import Sequence

from .base import Http, OfflineError, ServiceError, Verdict, error_json

ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"


class UrlHaus:
    name = "urlhaus"

    def __init__(self, http: Http, key: str | None) -> None:
        self.http = http
        self.key = key

    def _lookup(self, url: str) -> Verdict:
        headers = {"Auth-Key": self.key or "", "accept": "application/json"}
        status, body = self.http.request("POST", ENDPOINT, headers=headers, data={"url": url})
        if status != 200:
            raise ServiceError(self.name, error_json(body) or f"HTTP {status}")
        if not isinstance(body, dict) or body.get("query_status") != "ok":
            return Verdict(self.name, False, "no match")
        threat = str(body.get("threat") or "malware")
        url_status = str(body.get("url_status") or "unknown")
        tags = tuple(sorted(str(t) for t in body.get("tags", []) if t))
        return Verdict(self.name, True, f"{threat} ({url_status})", (threat, *tags))

    def check(self, urls: Sequence[str]) -> list[Verdict | ServiceError]:
        if not self.key:
            return [ServiceError(self.name, "no API key configured") for _ in urls]
        out: list[Verdict | ServiceError] = []
        for url in urls:
            try:
                out.append(self._lookup(url))
            except OfflineError as exc:
                out.append(ServiceError(self.name, f"network error: {exc}"))
            except ServiceError as exc:
                out.append(ServiceError(self.name, exc.message))
        return out
