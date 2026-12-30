<div align="center">

**blacklisturl**

Check URLs against an offline blocklist and online threat-intelligence services — from the command line, with keys or without.

[![CI](https://github.com/hridaydutta123/blacklisturl/actions/workflows/ci.yml/badge.svg)](https://github.com/hridaydutta123/blacklisturl/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hridaydutta123/blacklisturl)](https://github.com/hridaydutta123/blacklisturl/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-red.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-blue)](pyproject.toml)
[![Tests](https://img.shields.io/badge/tests-106%20passed-brightgreen)](tests)
[![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-261230.svg)](https://docs.astral.sh/ruff/)

[Quick start](#quick-start) · [Sources](#sources) · [CLI reference](docs/cli.md) · [Docs site](https://hridaydutta123.github.io/blacklisturl/) · [Data](data/README.md) · [Contributing](CONTRIBUTING.md)

</div>

---

## Why blacklisturl?

Most URL checkers need an API key before they answer anything. **blacklisturl
ships its own blocklist** — 135,076 known defacement and phishing URLs plus
2,122 defaced hosts — so it is useful the second it is installed, with no
network and no keys. Add keys and it queries Safe Browsing, VirusTotal and
URLhaus in the same pass, and merges everything into one verdict per URL.

| | blacklisturl | original script |
|---|---|---|
| Runtime | Python 3.11+ | Python 2.7 |
| Offline check | **135k bundled URLs + hosts** | none |
| Online sources | Safe Browsing v4, VirusTotal v3, URLhaus, OpenPhish | Safe Browsing v4, VirusTotal **v2** (retired), PhishTank, Web-of-Trust (**discontinued**) |
| Remote responses | parsed as JSON | `eval()`'d |
| Exit code for scripts | **0 clean / 1 listed / 2 error** | always 0 |
| Output | table, JSON, CSV | appended CSV |
| Tests, CI, types, docs | yes | none |

## Quick start

```sh
pipx install git+https://github.com/hridaydutta123/blacklisturl   # or: pip install .
# a wheel and sdist are also attached to every GitHub Release

blacklisturl check 'http://example.com/some/link'
```

```console
$ blacklisturl check --offline --sources local \
    'http://WWW.Babinet.cz/index.html?utm_source=twitter' 'https://example.com/'
URL                                                  STATUS  DETAIL
-----------------------------------------------------------------
http://WWW.Babinet.cz/index.html?utm_source=twitter  LISTED  local: phishing URL listed
https://example.com/                                 clean   local: not listed
$ echo $?
1
```

The exit code makes it a drop-in filter for shell pipelines: **0** nothing
flagged, **1** at least one URL listed, **2** usage or runtime error.

Check a whole file (one URL per line, or the `name<TAB>url` format of the
bundled research corpus), print only the flagged ones:

```console
$ blacklisturl check -q -f urls.txt
http://www.babinet.cz/index.html   LISTED  local: phishing URL listed
http://12com.net/                  LISTED  local: host listed (defacement)
```

## Sources

| Source | Needs a key? | What it adds |
|---|---|---|
| `local` | no | Bundled blocklist built from the research corpus in [`data/`](data/README.md): exact-URL matches for 135,076 defacement/phishing URLs, host-level matches for 2,122 defaced sites |
| `openphish` | no | [OpenPhish](https://openphish.com) community phishing feed, cached locally (`blacklisturl update`) |
| `safebrowsing` | yes (free) | [Google Safe Browsing v4](https://developers.google.com/safe-browsing/v4): malware, social engineering, unwanted software, potentially harmful applications — batched, 500 URLs per call |
| `virustotal` | yes (free) | [VirusTotal v3](https://docs.virustotal.com/) URL analysis: engine counts, polled until complete |
| `urlhaus` | yes (free) | [abuse.ch URLhaus](https://urlhaus.abuse.ch/api/): malware-distribution URLs with threat tags |

Pick a subset with `--sources local,urlhaus`; `--offline` skips every network
source and still uses the cached OpenPhish feed.

### Configuring keys

Keys are read from, in order of precedence: environment variables, a TOML
file, and the legacy `apikeys.txt` the 2017 script used.

```sh
export BLACKLISTURL_GOOGLE_SAFE_BROWSING_KEY=...
export BLACKLISTURL_VIRUSTOTAL_KEY=...
export BLACKLISTURL_URLHAUS_KEY=...
```

```toml
# ~/.config/blacklisturl/config.toml   (created for you by `blacklisturl services`)
[safebrowsing]
key = "..."   # Google Cloud console > APIs & Services > Credentials

[virustotal]
key = "..."   # https://www.virustotal.com/gui/my-apikey — free tier is fine

[urlhaus]
key = "..."   # https://urlhaus.abuse.ch/api/ — free account
```

```console
$ blacklisturl services
local         bundled blocklist (offline)    ready
openphish     OpenPhish community feed       ready (300 URLs cached)
safebrowsing  Google Safe Browsing v4        ready
virustotal    VirusTotal v3                  no key
urlhaus       abuse.ch URLhaus               no key
```

Keys are never written to output, logs or error messages.

## How it decides

Every URL is **canonicalised before lookup**: scheme and host are lower-cased
and IDNA-encoded, default ports and fragments are dropped, tracking
parameters (`utm_*`, `fbclid`, …) are removed and the remaining query
parameters are sorted. So `HTTP://WWW.Babinet.cz:80/index.html?utm_source=x`
finds `http://www.babinet.cz/index.html` in the list.

- **Exact URL** listed → flagged with its category (`defacement` or `phishing`).
- **Host** listed → flagged as `defacement`. Host entries are only created
  for sites that were defaced as a whole; shared platforms such as
  `pastehtml.com` or `*.github.io` stay at exact-URL granularity so one
  phony page does not condemn the whole host.
- A source that errors (bad key, quota, network) is reported as an error on
  that URL and never aborts the run.

With `--follow-redirects` short links are resolved (a one-byte `Range`
request — the body is never fetched) and **every hop of the chain is
checked**, not just the landing page.

## Output formats

```console
$ blacklisturl check --offline --format csv 'http://www.babinet.cz/index.html' 'https://example.com/'
url,canonical,host,status,sources,categories,errors,final_url
http://www.babinet.cz/index.html,http://www.babinet.cz/index.html,www.babinet.cz,LISTED,local,phishing,,
https://example.com/,https://example.com/,example.com,clean,,,,
```

`--format json` returns `{"flagged": bool, "checked": n, "results": [...]}` with
per-source verdicts, categories, redirect chain and errors — ready for `jq`.
Table output is coloured when stdout is a terminal (`--no-color` to disable).

## Performance

Measured on this project's CI-class runner (AMD EPYC, 4 vCPU, Python 3.13),
bundled blocklist only. Every number is reproducible from the commands shown.

| Workload | Wall time | Peak RSS |
|---|---:|---:|
| Cold start + check 1 URL | **0.16 – 0.26 s** | 80 MiB |
| Check 20,000 URLs | **0.63 s** (~32k URLs/s) | 84 MiB |
| Check 100,000 URLs | **2.25 s** (~44k URLs/s) | 149 MiB |

```sh
head -n 100000 data/name_and_url.txt > /tmp/urls.txt
time blacklisturl check --offline -q -f /tmp/urls.txt
```

The blocklist is pre-keyed at build time, so startup is one 1.6 MB gzip
read and one JSON parse — no per-entry normalisation.

## Command-line reference

```
blacklisturl check URL [URL ...] [-f FILE] [--format table|json|csv] [-o FILE]
                       [--sources local,openphish,safebrowsing,virustotal,urlhaus]
                       [--offline] [--no-local] [--list FILE] [--follow-redirects]
                       [--timeout SECS] [--no-color] [-q]
blacklisturl services            # which sources are configured, where to put keys
blacklisturl update              # refresh the OpenPhish feed cache
blacklisturl info [--json]       # blocklist and feed statistics
blacklisturl --config FILE ...   # use a specific TOML key file
```

Full reference: [docs/cli.md](docs/cli.md) · Site: **https://hridaydutta123.github.io/blacklisturl/**

## Use as a library

```python
from blacklisturl.checker import Checker
from blacklisturl.blocklist import Blocklist
from blacklisturl.services.safebrowsing import SafeBrowsing
from blacklisturl.services.base import Http

checker = Checker(
    lists=[Blocklist.bundled()],
    services=[SafeBrowsing(Http(), key="...")],
)
report = checker.check(["http://www.babinet.cz/index.html"])[0]
assert report.flagged and report.categories == ["phishing"]
```

## Data

The repository ships two research datasets from the original project in
[`data/`](data/README.md); `scripts/build_blocklist.py` derives the bundled
blocklist from them. See [data/README.md](data/README.md) for schemas, counts
and caveats (the corpus is a 2013 snapshot — it is a floor, not a ceiling;
that is what the online sources are for).

## What changed since the 2017 script

The original `checkBlackListing.py` is kept under [`legacy/`](legacy/) for
reference. It ran on Python 2 only, `eval()`'d a remote response, called two
APIs that no longer exist, and appended to a CSV. The 2026 rewrite is a typed,
tested Python package; see [CHANGELOG.md](CHANGELOG.md) for the full list.

## Contributing

Issues and pull requests are welcome — bug reports with a repro command are
especially useful.

```sh
uv venv && uv pip install -e '.[dev]'
pytest                 # 106 tests
ruff check . && ruff format --check .
mypy
```

See [CONTRIBUTING.md](CONTRIBUTING.md). Please report vulnerabilities
privately as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 blacklisturl contributors. The datasets in `data/`
are third-party research data with their own provenance — see
[data/README.md](data/README.md).
