<div align="center">

**blacklisturl**

Check URLs against blocklists and threat-intelligence services — offline by default, online when you have keys.

[![CI](https://github.com/hridaydutta123/blacklisturl/actions/workflows/ci.yml/badge.svg)](https://github.com/hridaydutta123/blacklisturl/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hridaydutta123/blacklisturl)](https://github.com/hridaydutta123/blacklisturl/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-red.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13%20%7C%203.14-blue)](pyproject.toml)
[![Tests](https://img.shields.io/badge/tests-106%20passed-brightgreen)](tests)
[![Code style: ruff](https://img.shields.io/badge/code%20style-ruff-261230.svg)](https://docs.astral.sh/ruff/)

[Quick start](#quick-start) · [Sources](#sources) · [CLI reference](docs/cli.md) · [Docs site](https://hridaydutta123.github.io/blacklisturl/) · [Data](data/README.md) · [Contributing](CONTRIBUTING.md)

</div>

---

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

Check a whole file (one URL per line, or `name<TAB>url` lines), printing only
the flagged ones:

```console
$ blacklisturl check -q -f urls.txt
http://www.babinet.cz/index.html   LISTED  local: phishing URL listed
http://12com.net/                  LISTED  local: host listed (defacement)
```

## Sources

| Source | Needs a key? | What it adds |
|---|---|---|
| `local` | no | Bundled blocklist: 135,076 defacement/phishing URLs plus 2,122 defaced hosts — works completely offline |
| `openphish` | no | OpenPhish community phishing feed, cached with `blacklisturl update` |
| `safebrowsing` | yes (free) | Google Safe Browsing v4 — malware, social engineering, unwanted software, potentially harmful applications — batched, 500 URLs per call |
| `virustotal` | yes (free) | VirusTotal v3 URL analysis — engine counts, polled until complete |
| `urlhaus` | yes (free) | abuse.ch URLhaus malware URLs, with threat tags |

Pick a subset with `--sources local,urlhaus`; `--offline` skips every network
source and still uses the cached OpenPhish feed.

### Configuring keys

Keys are read from, in order of precedence: environment variables, a TOML
file, and a legacy `apikeys.txt` in the current directory.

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

Keys are never written to output, logs, or error messages.

## How it decides

Every URL is **canonicalised before lookup**: scheme and host are lower-cased
and IDNA-encoded, default ports and fragments are dropped, tracking
parameters (`utm_*`, `fbclid`, …) are removed and the remaining query
parameters are sorted. So `HTTP://WWW.Babinet.cz:80/index.html?utm_source=x`
finds `http://www.babinet.cz/index.html` in the list.

- **Exact URL** listed → flagged with its category (`defacement` or `phishing`).
- **Host** listed → flagged as `defacement`. Host entries cover sites
  defaced as a whole; shared platforms such as `pastehtml.com` or
  `*.github.io` stay at exact-URL granularity so one phony page does not
  condemn the whole host.
- A source that errors (bad key, quota, network) is reported on that URL and
  never aborts the run or blocks the other sources.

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
Table output is colourised when stdout is a terminal (`--no-color` to disable).

## Performance

Measured on this project's CI-class runner (AMD EPYC, 4 vCPU, Python 3.13),
bundled blocklist only. Every number is reproducible.

| Workload | Wall time | Peak RSS |
|---|---:|---:|
| Cold start + check 1 URL | **0.16 – 0.26 s** | 80 MiB |
| Check 20,000 URLs | **0.63 s** (~32k URLs/s) | 84 MiB |
| Check 100,000 URLs | **2.25 s** (~44k URLs/s) | 149 MiB |

```sh
head -n 100000 data/name_and_url.txt > /tmp/urls.txt
time blacklisturl check --offline -q -f /tmp/urls.txt
```

The blocklist is pre-keyed at build time, so startup is one 1.6 MB gzip read
and one JSON parse — no per-entry normalisation.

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

report.url          # "http://www.babinet.cz/index.html"
report.canonical    # normalised form
report.host         # "www.babinet.cz"
report.flagged      # True
report.categories   # ["phishing"]
report.errors       # {} — unless a source failed
report.to_dict()    # JSON-friendly dict
```

Each source yields one `Verdict` (service, flagged, detail, categories).
Errors surface as entries in `report.errors`, never as raised exceptions.

## Custom lists

```python
my_list = Blocklist(["http://evil.example/bad"], name="mine")
checker = Checker(lists=[Blocklist.bundled(), my_list])
```

## API key discovery

```python
from blacklisturl.config import load_keys

keys = load_keys()   # env > TOML > legacy apikeys.txt
keys.safebrowsing    # str | None
```

## Data

The repository ships research datasets used to build the bundled blocklist;
see [data/README.md](data/README.md) for schemas, counts and caveats. The
blocklist itself is derived by `scripts/build_blocklist.py` and pre-keyed so
loading costs no per-entry normalisation.

Only the blacklisturl code is MIT-licensed; the data files are research data
carried as-is, with no new licence grant.

## Contributing

Issues and pull requests are welcome — bug reports with a repro command are
especially useful.

```sh
uv venv && uv pip install -e '.[dev]'
pytest                 # 106 tests
ruff check . && ruff format --check .
mypy
```

CI runs these steps on Python 3.11–3.14. Add a test for new behaviour and
keep coverage from dropping.

Never commit API keys — use the `FakeAdapter` in `tests/conftest.py` to serve
canned responses instead. Keep host-level entries whole-site only; shared
platforms stay at exact-URL granularity.

See [CONTRIBUTING.md](CONTRIBUTING.md), and report vulnerabilities privately
as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 blacklisturl contributors.
