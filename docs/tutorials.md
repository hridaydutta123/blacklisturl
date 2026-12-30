# Tutorials

## Tutorial 1 — Your first check

```sh
pipx install git+https://github.com/hridaydutta123/blacklisturl
blacklisturl check 'https://example.com/'
```

You get a table, a status per URL and an exit code (`0` clean, `1` listed,
`2` error). That is the whole product in one line.

## Tutorial 2 — Batch-check a file

```sh
printf 'https://example.com/\nhttp://www.babinet.cz/index.html\n' > urls.txt
blacklisturl check -q -f urls.txt
```

`-q` prints only flagged URLs, which is what you want in a pipeline.

## Tutorial 3 — Turn it into a gate

```sh
#!/usr/bin/env bash
set -euo pipefail
if blacklisturl check --offline -q -f urls.txt; then
  echo "all clean"
else
  echo "flagged URLs found" >&2
  exit 1
fi
```

## Tutorial 4 — Add an online source

```sh
export BLACKLISTURL_URLHAUS_KEY=...
blacklisturl check --sources local,urlhaus -f urls.txt
```

Errors from a source are reported on the URL and never abort the run, so a
bad key degrades gracefully instead of failing the whole batch.

## Tutorial 5 — Use it as a library

```python
from blacklisturl.checker import Checker
from blacklisturl.blocklist import Blocklist

report = Checker(lists=[Blocklist.bundled()]).check(
    ["http://www.babinet.cz/index.html"]
)[0]
print(report.flagged, report.categories)
```
