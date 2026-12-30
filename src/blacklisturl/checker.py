"""Orchestration: normalise inputs, consult every source, build reports."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import TextIO

import requests
from urllib3.util.retry import Retry

from .normalize import InvalidURL, canonicalize, host_of
from .services.base import (
    Http,
    OfflineError,
    Report,
    Service,
    ServiceError,
    Verdict,
)

USER_AGENT = "blacklisturl (+https://github.com/hridaydutta123/blacklisturl)"
DEFAULT_TIMEOUT = 10.0


def make_session() -> requests.Session:
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    retry = Retry(
        total=2,
        backoff_factor=0.5,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset({"GET", "POST"}),
    )
    adapter = requests.adapters.HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return session


@dataclass
class Checker:
    """Runs every configured source against a batch of URLs."""

    lists: list[Service] = field(default_factory=list)
    services: list[Service] = field(default_factory=list)
    follow_redirects: bool = False
    http: Http = field(default_factory=lambda: Http(make_session(), DEFAULT_TIMEOUT))

    @property
    def sources(self) -> list[Service]:
        return [*self.lists, *self.services]

    def _redirect_chain(self, url: str) -> list[str]:
        """Return every URL the request passes through, including the final one.

        The body is never read: a one-byte Range request is enough to learn
        where the server points.
        """
        response = self.http.session.get(
            url,
            timeout=self.http.timeout,
            stream=True,
            allow_redirects=True,
            headers={"Range": "bytes=0-0"},
        )
        try:
            chain = [r.url for r in response.history] + [response.url]
        finally:
            response.close()
        return [hop for hop in chain if hop]

    def _candidates(self, raw: str, report: Report) -> list[str]:
        """The URLs worth checking: the input, plus redirect hops if requested."""
        if not self.follow_redirects:
            return [raw]
        try:
            hops = self._redirect_chain(raw)
        except requests.RequestException as exc:
            report.errors["redirects"] = f"could not follow redirects: {exc}"
            return [raw]
        report.hops = hops
        candidates = [raw]
        for hop in hops:
            if hop not in candidates:
                candidates.append(hop)
        return candidates

    def _consult(self, source: Service, candidates: Sequence[str], report: Report) -> None:
        try:
            results = source.check(candidates)
        except ServiceError as exc:
            report.errors[exc.service] = exc.message
            return
        except OfflineError as exc:
            report.errors[source.name] = f"network error: {exc}"
            return
        clean: list[Verdict] = []
        for result in results:
            if isinstance(result, ServiceError):
                report.errors.setdefault(result.service, result.message)
            elif result.flagged:
                report.verdicts.append(result)
            else:
                clean.append(result)
        # Show one "nothing found" line per source only if nothing it said was flagged.
        if clean and not any(v.service == source.name for v in report.verdicts):
            report.verdicts.append(clean[-1])

    def check(self, urls: Sequence[str]) -> list[Report]:
        reports: list[Report] = []
        for raw in urls:
            report = Report(url=raw)
            reports.append(report)
            try:
                report.canonical = canonicalize(raw)
                report.host = host_of(raw)
            except InvalidURL as exc:
                report.errors["input"] = f"invalid URL: {exc}"
                continue
            candidates = self._candidates(raw, report)
            for source in self.sources:
                self._consult(source, candidates, report)
        return reports


def parse_lines(text: str) -> list[str]:
    """Extract URLs from ``name<TAB>url`` or one-URL-per-line text."""
    out: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "\t" in line:
            line = line.split("\t")[-1].strip()
        out.append(line)
    return out


def read_inputs(args: Sequence[str], files: Sequence[str], stdin: TextIO) -> list[str]:
    """Collect URLs from arguments and files (``-`` means stdin)."""
    urls: list[str] = [a.strip() for a in args if a.strip()]
    for name in files:
        if name == "-":
            urls.extend(parse_lines(stdin.read()))
            continue
        with open(name, encoding="utf-8", errors="replace") as fh:
            urls.extend(parse_lines(fh.read()))
    return urls
