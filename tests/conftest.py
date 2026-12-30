from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from typing import Any

import pytest
import requests

from blacklisturl.blocklist import Blocklist, OpenPhish
from blacklisturl.services.base import Http

Route = tuple[str, Callable[[requests.PreparedRequest], tuple[int, Any, dict[str, str]]]]

HttpPair = tuple["Http", "FakeAdapter"]

LISTED = "http://www.sinduscongoias.com.br/index.html"
LISTED_PHISH = "http://pastehtml.com/view/bd4pb74ff.html"
DEFACED_HOST = "http://12com.net/any/page.html"


class FakeAdapter(requests.adapters.BaseAdapter):
    """Routes requests to canned handlers by URL substring."""

    def __init__(self, routes: list[Route]) -> None:
        super().__init__()
        self.routes = routes
        self.calls: list[requests.PreparedRequest] = []

    def send(self, request: requests.PreparedRequest, **kwargs: Any) -> requests.Response:
        self.calls.append(request)
        for pattern, handler in self.routes:
            if pattern in request.url:
                status, payload, headers = handler(request)
                response = requests.Response()
                response.status_code = status
                response.headers.update(headers)
                if isinstance(payload, bytes):
                    response._content = payload
                elif isinstance(payload, str):
                    response._content = payload.encode()
                else:
                    response._content = json.dumps(payload).encode()
                response._content_consumed = True
                response.request = request
                response.url = request.url
                response.reason = "fake"
                return response
        raise requests.ConnectionError(f"no route for {request.url}")

    def close(self) -> None:  # pragma: no cover
        return None


def make_http(routes: list[Route]) -> tuple[Http, FakeAdapter]:
    adapter = FakeAdapter(routes)
    session = requests.Session()
    session.mount("https://", adapter)
    session.mount("http://", adapter)
    return Http(session, timeout=1.0), adapter


@pytest.fixture
def http() -> tuple[Http, FakeAdapter]:
    return make_http([])


@pytest.fixture
def local() -> Blocklist:
    return Blocklist.bundled()


@pytest.fixture
def cache(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> Iterator[Any]:
    monkeypatch.setenv("BLACKLISTURL_CACHE", str(tmp_path / "cache"))
    return tmp_path


@pytest.fixture
def openphish_cached(cache: Any) -> OpenPhish:
    feed = OpenPhish()
    feed.path.parent.mkdir(parents=True)
    feed.path.write_text("https://evil.example/login\nhttps://phish.example\n\n")
    feed.load(force=True)
    return feed
