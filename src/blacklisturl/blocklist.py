"""Offline blocklists: the bundled corpus, user-supplied lists, cached feeds."""

from __future__ import annotations

import gzip
import importlib.resources
import json
import os
import time
from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from .normalize import InvalidURL, host_of, match_key
from .services.base import (
    Http,
    OfflineError,
    Service,
    ServiceError,
    Verdict,
)

OPENPHISH_FEED = "https://openphish.com/feed.txt"
OPENPHISH_FILE = "openphish.txt"
OPENPHISH_MAX_AGE = 6 * 3600
MAX_FEED_BYTES = 20_000_000


def cache_dir(env: Mapping[str, str] | None = None) -> Path:
    env = os.environ if env is None else env
    if env.get("BLACKLISTURL_CACHE"):
        return Path(env["BLACKLISTURL_CACHE"])
    xdg = env.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(xdg) / "blacklisturl"


class Blocklist(Service):
    """Exact-URL blocklist with optional host-level entries."""

    def __init__(
        self,
        urls: Mapping[str, str] | Iterable[str] = (),
        hosts: Iterable[str] = (),
        *,
        name: str,
        default_kind: str = "listed",
    ) -> None:
        self.name = name
        self.default_kind = default_kind
        self.urls: dict[str, str] = {}
        self.hosts: set[str] = set()
        self.updated_at: float | None = None
        self.add(urls)

    def add(self, entries: Mapping[str, str] | Iterable[str]) -> None:
        items: Iterable[tuple[str, str]] = (
            entries.items()
            if isinstance(entries, Mapping)
            else ((e, self.default_kind) for e in entries)
        )
        for entry, kind in items:
            try:
                self.urls.setdefault(match_key(entry), kind)
            except InvalidURL:
                continue

    def add_hosts(self, hosts: Iterable[str]) -> None:
        """Accept bare hosts, ``host/path`` and ``scheme://host/path`` entries."""
        for host in hosts:
            bare = host.split("://", 1)[-1].split("/", 1)[0].strip(" .")
            try:
                parsed = host_of(f"http://{bare}") if bare else None
            except InvalidURL:
                continue
            if parsed:
                self.hosts.add(parsed)

    @classmethod
    def bundled(cls) -> Blocklist:
        resource = importlib.resources.files("blacklisturl").joinpath("data/blocklist.json.gz")
        with resource.open("rb") as fh:
            payload: dict[str, Any] = json.loads(gzip.decompress(fh.read()))
        # Entries are pre-keyed by scripts/build_blocklist.py, so assign directly.
        blocklist = cls(name="local")
        blocklist.urls = payload["urls"]
        blocklist.hosts = set(payload["hosts"])
        return blocklist

    @classmethod
    def from_file(cls, path: Path | str) -> Blocklist:
        path = Path(path)
        text = path.read_text(encoding="utf-8", errors="replace")
        lines = (ln.strip() for ln in text.splitlines())
        return cls(
            (ln for ln in lines if ln and not ln.startswith("#")),
            name=f"list:{path.name}",
        )

    def __len__(self) -> int:
        return len(self.urls) + len(self.hosts)

    def lookup(self, url: str) -> Verdict:
        try:
            key = match_key(url)
            host = host_of(url)
        except InvalidURL as exc:
            return Verdict(self.name, False, f"invalid URL: {exc}")
        kind = self.urls.get(key)
        if kind:
            return Verdict(self.name, True, f"{kind} URL listed", (kind,))
        if host in self.hosts:
            return Verdict(self.name, True, "host listed (defacement)", ("defacement",))
        return Verdict(self.name, False, "not listed")

    def check(self, urls: Sequence[str]) -> list[Verdict | ServiceError]:
        return [self.lookup(u) for u in urls]


class Feed(Blocklist):
    """A remote plain-text feed cached under the user's cache directory."""

    feed_url: str
    file_name: str
    max_age: int = OPENPHISH_MAX_AGE

    def __init__(self, *, default_kind: str = "listed") -> None:
        super().__init__(name=type(self).__name__.lower(), default_kind=default_kind)

    @property
    def path(self) -> Path:
        return cache_dir() / self.file_name

    @property
    def age(self) -> float | None:
        """Seconds since the cached copy was written, or None when absent."""
        try:
            if not self.path.is_file():
                return None
            return time.time() - self.path.stat().st_mtime
        except OSError:
            return None

    @property
    def fresh(self) -> bool:
        age = self.age
        return age is not None and age <= self.max_age

    def load(self, *, force: bool = False) -> bool:
        """Load the cached copy. Returns False when absent or stale."""
        if not force and not self.fresh:
            return False
        try:
            text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return False
        self.urls.clear()
        self.add(ln.strip() for ln in text.splitlines() if ln.strip())
        self.updated_at = self.age
        return True

    def refresh(self, http: Http) -> int:
        """Download the feed, cache it, and load it. Returns the entry count."""
        status, text = http.request("GET", self.feed_url, raw_text=True)
        if status != 200:
            raise ServiceError(self.name, f"feed returned HTTP {status}")
        stripped = text.lstrip()
        if len(text) > MAX_FEED_BYTES or not stripped or stripped.startswith("<"):
            raise ServiceError(self.name, "feed response does not look like a URL list")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(text, encoding="utf-8")
        if not self.load(force=True):
            raise ServiceError(self.name, "cached feed could not be read back")
        return len(self.urls)


class OpenPhish(Feed):
    """OpenPhish community feed: phishing URLs, no key required."""

    feed_url = OPENPHISH_FEED
    file_name = OPENPHISH_FILE

    def __init__(self) -> None:
        super().__init__(default_kind="phishing")


FEEDS: tuple[type[Feed], ...] = (OpenPhish,)


def refresh_feeds(http: Http) -> list[tuple[str, int, str | None]]:
    """Refresh every known feed. Returns (feed, entries, error) rows."""
    results: list[tuple[str, int, str | None]] = []
    for cls in FEEDS:
        feed = cls()
        try:
            results.append((feed.name, feed.refresh(http), None))
        except (ServiceError, OfflineError, OSError) as exc:
            results.append((feed.name, 0, str(exc)))
    return results
