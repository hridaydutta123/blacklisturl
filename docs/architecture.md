# Architecture

This page explains how `blacklisturl` is put together. It is short on purpose —
the code is the authority, this is the map.

## Pipeline

```
URLs  ->  read_inputs  ->  Checker.check  ->  Report  ->  render_*  ->  stdout
```

1. **`read_inputs`** (`src/blacklisturl/checker.py`) collects URLs from
   arguments, files (`-f`, repeatable, `-` for stdin) and piped stdin. Plain
   lines and `name<TAB>url` lines are both accepted; `#` comments and blanks
   are skipped.
2. **`Checker.check`** normalises each URL, builds the candidate list
   (input, plus redirect hops when `--follow-redirects`), and consults every
   source in order.
3. Each source returns one `Verdict` per candidate (service, flagged, detail,
   categories) or a `ServiceError`. Errors never raise across the boundary.
4. **`Report`** aggregates verdicts, errors and the redirect chain for one
   input URL. `report.flagged` is true if any verdict is flagged.
5. **`render_table` / `render_json` / `render_csv`** (`src/blacklisturl/report.py`)
   format the reports; `emit` writes them.

## URL canonicalisation (`src/blacklisturl/normalize.py`)

- Scheme and host lower-cased, IDNA-encoded, trailing dot stripped.
- Default ports (`:80` for http, `:443` for https) and fragments dropped.
- Tracking parameters (`utm_*`, `fbclid`, `gclid`, …) removed.
- Remaining query parameters sorted.
- Path percent-encoded with a conservative safe set; the path is never
  rewritten semantically.
- Scheme-independent `match_key` is used for blocklist lookups, so
  `http://` and `https://` variants of the same URL resolve to one entry.

Invalid input raises `InvalidURL` and is recorded on the report, never
crashing the run.

## Blocklist (`src/blacklisturl/blocklist.py`)

- `Blocklist.bundled()` loads `src/blacklisturl/data/blocklist.json.gz` — one
  gzip read, one JSON parse. Entries are **pre-keyed at build time** by
  `scripts/build_blocklist.py`, so loading does no per-entry normalisation.
- `urls` is a `dict[key, kind]` (`defacement` / `phishing`).
- `hosts` is a `set` of hosts that were defaced as a whole. Shared platforms
  (`pastehtml.com`, `*.github.io`, …) are deliberately excluded, so one phony
  page does not condemn an entire host.
- `Feed` (OpenPhish) subclasses `Blocklist` and caches its plain-text feed
  under `$BLACKLISTURL_CACHE` with a 6-hour freshness window.
- `lookup()` returns `Verdict(service, flagged, detail, categories)`.

## Sources (`src/blacklisturl/services/`)

All sources implement one method:

```python
def check(self, urls) -> list[Verdict | ServiceError]:   # one result per input, in order
```

- `SafeBrowsing` — Safe Browsing v4 `threatMatches:find`, batched 500 URLs
  per call, four threat types.
- `VirusTotal` — v3: submit URL, poll the analysis until `completed`, then
  read engine counts.
- `UrlHaus` — v1 URL lookup, one request per URL.
- Every HTTP call goes through `Http` (a thin `requests` wrapper) so tests
  can inject a `FakeAdapter` instead of the network.

## Keys (`src/blacklisturl/config.py`)

Precedence, highest first: environment variables (`BLACKLISTURL_*_KEY`),
TOML config file (`$BLACKLISTURL_CONFIG` or
`~/.config/blacklisturl/config.toml`), then legacy `apikeys.txt`. Template
placeholders (`...`, `<API-Key>`, empty) are ignored. Keys are never printed,
logged, or included in error messages.

## Redirects

`--follow-redirects` resolves the chain with a one-byte `Range: bytes=0-0`
request — the body is never read — and checks every hop, not just the landing
page. The chain is recorded on the report as `hops`.

## Exit codes

`0` nothing flagged, `1` at least one URL listed, `2` usage or runtime error.
This makes `blacklisturl` a drop-in filter in shell pipelines.
