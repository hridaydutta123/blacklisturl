"""Shared shapes for every lookup source."""

from __future__ import annotations

import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

import requests


@dataclass(frozen=True)
class Verdict:
    """One source's opinion about one URL."""

    service: str
    flagged: bool
    detail: str = ""
    categories: tuple[str, ...] = ()


@dataclass(eq=False)
class ServiceError(Exception):
    """A source could not be consulted (bad key, network, quota).

    Not frozen: Python assigns ``__traceback__`` when the exception is raised.
    """

    service: str
    message: str

    def __str__(self) -> str:
        return f"{self.service}: {self.message}"


class Service(Protocol):
    name: str

    def check(self, urls: Sequence[str]) -> list[Verdict | ServiceError]: ...


@dataclass
class Http:
    """Thin requests wrapper so tests can inject canned responses."""

    session: requests.Session
    timeout: float = 10.0

    def request(
        self, method: str, url: str, *, raw_text: bool = False, **kwargs: Any
    ) -> tuple[int, Any]:
        try:
            response = self.session.request(
                method, url, timeout=self.timeout, allow_redirects=True, **kwargs
            )
        except requests.RequestException as exc:
            raise OfflineError(str(exc)) from exc
        if raw_text:
            return response.status_code, response.text
        try:
            body: Any = response.json()
        except ValueError:
            body = response.text[:300]
        return response.status_code, body


class OfflineError(Exception):
    """Transport-level failure (no response at all)."""


@dataclass
class Report:
    """Everything learned about one input URL."""

    url: str
    canonical: str = ""
    host: str = ""
    hops: list[str] = field(default_factory=list)
    verdicts: list[Verdict] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)

    @property
    def flagged(self) -> bool:
        return any(v.flagged for v in self.verdicts)

    @property
    def categories(self) -> list[str]:
        seen: list[str] = []
        for v in self.verdicts:
            for c in v.categories:
                if c not in seen:
                    seen.append(c)
        return seen

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "url": self.url,
            "canonical": self.canonical,
            "host": self.host,
            "flagged": self.flagged,
            "categories": self.categories,
            "verdicts": [
                {
                    "service": v.service,
                    "flagged": v.flagged,
                    "detail": v.detail,
                    "categories": list(v.categories),
                }
                for v in self.verdicts
            ],
        }
        if self.hops:
            out["redirect_chain"] = self.hops
        if self.errors:
            out["errors"] = self.errors
        return out


def error_json(body: Any) -> str | None:
    """Extract a human message from a JSON error body (Google/VT shaped)."""
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, dict):
            msg = err.get("message")
            if isinstance(msg, str):
                return msg
            code = err.get("code")
            if isinstance(code, str):
                return code
        if isinstance(body.get("error"), str):
            return str(body["error"])
        query_status = body.get("query_status")
        if isinstance(query_status, str):
            return f"query_status={query_status}"
    return None


def json_text(value: Any) -> str:
    return json.dumps(value, ensure_ascii=True, sort_keys=True)[:300]
