"""Google Safe Browsing v4 (threatMatches.find). One call per 500 URLs."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from .base import Http, OfflineError, ServiceError, Verdict, error_json

ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
THREAT_TYPES = (
    "MALWARE",
    "SOCIAL_ENGINEERING",
    "UNWANTED_SOFTWARE",
    "POTENTIALLY_HARMFUL_APPLICATION",
)
THREAT_LABELS = {
    "MALWARE": "malware",
    "SOCIAL_ENGINEERING": "phishing",
    "UNWANTED_SOFTWARE": "unwanted-software",
    "POTENTIALLY_HARMFUL_APPLICATION": "harmful-application",
}
BATCH = 500
CLIENT_ID = "blacklisturl"


class SafeBrowsing:
    name = "safebrowsing"

    def __init__(self, http: Http, key: str | None) -> None:
        self.http = http
        self.key = key

    def _batch(self, urls: Sequence[str]) -> dict[int, set[str]]:
        payload = {
            "client": {"clientId": CLIENT_ID, "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": list(THREAT_TYPES),
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": u} for u in urls],
            },
        }
        status, body = self.http.request("POST", ENDPOINT, params={"key": self.key}, json=payload)
        if status != 200:
            raise ServiceError(self.name, error_json(body) or f"HTTP {status}")

        found: dict[int, set[str]] = {}
        matches: Any = body.get("matches", []) if isinstance(body, dict) else []
        for match in matches:
            if not isinstance(match, dict):
                continue
            url = match.get("threat", {}).get("url")
            threat = match.get("threatType")
            if not url or not threat:
                continue
            for idx, candidate in enumerate(urls):
                if candidate == url:
                    found.setdefault(idx, set()).add(str(threat))
        return found

    def check(self, urls: Sequence[str]) -> list[Verdict | ServiceError]:
        if not self.key:
            return [ServiceError(self.name, "no API key configured") for _ in urls]
        out: list[Verdict | ServiceError] = []
        for start in range(0, len(urls), BATCH):
            chunk = list(urls[start : start + BATCH])
            try:
                found = self._batch(chunk)
            except OfflineError as exc:
                out.extend(ServiceError(self.name, f"network error: {exc}") for _ in chunk)
            except ServiceError as exc:
                out.extend(ServiceError(self.name, exc.message) for _ in chunk)
            else:
                out.extend(self._verdicts(chunk, found))
        return out

    @staticmethod
    def _verdicts(chunk: Sequence[str], found: dict[int, set[str]]) -> list[Verdict]:
        verdicts = []
        for idx in range(len(chunk)):
            threats = sorted(found.get(idx, ()))
            verdicts.append(
                Verdict(
                    SafeBrowsing.name,
                    bool(threats),
                    ", ".join(THREAT_LABELS.get(t, t.lower()) for t in threats) or "no match",
                    tuple(THREAT_LABELS.get(t, t.lower()) for t in threats),
                )
            )
        return verdicts
