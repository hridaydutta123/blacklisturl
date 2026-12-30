"""VirusTotal v3 URL analysis: submit, then poll the analysis until complete."""

from __future__ import annotations

import time
from collections.abc import Sequence
from typing import Any

from .base import Http, OfflineError, ServiceError, Verdict, error_json

SUBMIT = "https://www.virustotal.com/api/v3/urls"
ANALYSIS = "https://www.virustotal.com/api/v3/analyses/{id}"
FLAGGING = ("malicious", "suspicious")
HARMLESS_LABELS = {"harmless", "undetected"}


class VirusTotal:
    name = "virustotal"

    def __init__(self, http: Http, key: str | None, *, poll: int = 4, backoff: float = 2.0) -> None:
        self.http = http
        self.key = key
        self.poll = poll
        self.backoff = backoff
        self._sleep = time.sleep

    def _headers(self) -> dict[str, str]:
        return {"x-apikey": self.key or "", "accept": "application/json"}

    def _submit(self, url: str) -> str:
        status, body = self.http.request("POST", SUBMIT, headers=self._headers(), data={"url": url})
        if status != 200:
            raise ServiceError(self.name, error_json(body) or f"HTTP {status}")
        analysis_id = body.get("data", {}).get("id") if isinstance(body, dict) else None
        if not analysis_id:
            raise ServiceError(self.name, "unexpected response (no analysis id)")
        return str(analysis_id)

    def _fetch(self, analysis_id: str) -> dict[str, Any] | None:
        """Return the finished analysis attributes, or None while still queued."""
        status, body = self.http.request(
            "GET", ANALYSIS.format(id=analysis_id), headers=self._headers()
        )
        if status != 200:
            raise ServiceError(self.name, error_json(body) or f"HTTP {status}")
        attrs = body.get("data", {}).get("attributes", {}) if isinstance(body, dict) else {}
        if attrs.get("status") != "completed":
            return None
        return attrs

    def _verdict(self, attrs: dict[str, Any]) -> Verdict:
        stats = attrs.get("stats", {})
        flagged = {k: int(stats.get(k, 0) or 0) for k in FLAGGING}
        total = sum(int(v) for v in stats.values())
        categories = tuple(k for k, n in flagged.items() if n)
        detail = ", ".join(f"{k}={n}" for k, n in flagged.items()) + f" of {total} engines"
        return Verdict(self.name, bool(categories), detail, categories)

    def check(self, urls: Sequence[str]) -> list[Verdict | ServiceError]:
        if not self.key:
            return [ServiceError(self.name, "no API key configured") for _ in urls]
        out: list[Verdict | ServiceError] = []
        for url in urls:
            try:
                analysis_id = self._submit(url)
                attrs = None
                for attempt in range(self.poll + 1):
                    attrs = self._fetch(analysis_id)
                    if attrs is not None:
                        break
                    if attempt < self.poll:
                        self._sleep(self.backoff * (attempt + 1))
            except OfflineError as exc:
                out.append(ServiceError(self.name, f"network error: {exc}"))
            except ServiceError as exc:
                out.append(ServiceError(self.name, exc.message))
            else:
                out.append(
                    self._verdict(attrs)
                    if attrs is not None
                    else ServiceError(self.name, "analysis still queued (rate limited)")
                )
        return out
