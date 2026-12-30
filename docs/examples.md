# Cookbook

Common recipes. All examples assume `blacklisturl` is on your `PATH`.

## Check one URL

```console
$ blacklisturl check 'https://evil.example/login'
URL                     STATUS  DETAIL
------------------------------------
https://evil.example/   LISTED  local: phishing URL listed
$ echo $?
1
```

## Batch-check a file

```sh
blacklisturl check -q -f urls.txt
```

Files take one URL per line or `name<TAB>url` lines:

```console
user	http://evil.example/bad
clean	https://example.com
```

## Print only problems (script-friendly)

```sh
blacklisturl check -q -f urls.txt > flagged.txt
```

Exit code `1` means at least one URL was flagged; use it in `&&`/`||` chains.

## Output JSON for `jq`

```sh
blacklisturl check --format json -f urls.txt \
  | jq '.results[] | select(.flagged == true) | .url'
```

## CSV for spreadsheets

```sh
blacklisturl check --format csv -f urls.txt > report.csv
```

## Write the report to a file

```sh
blacklisturl check -f urls.txt -o report.json --format json
```

## Use a custom blocklist

```sh
blacklisturl check --no-local --list my-blocklist.txt -f urls.txt
```

`my-blocklist.txt` is one URL per line.

## Check every hop of a short link

```sh
blacklisturl check --follow-redirects https://short.example/xyz
```

A one-byte `Range` request resolves the chain; the body is never downloaded.

## Configure API keys once

```sh
blacklisturl services
# then fill in ~/.config/blacklisturl/config.toml, or export:
export BLACKLISTURL_GOOGLE_SAFE_BROWSING_KEY=...
export BLACKLISTURL_VIRUSTOTAL_KEY=...
export BLACKLISTURL_URLHAUS_KEY=...
```

## Refresh the OpenPhish feed

```sh
blacklisturl update
```

Then `blacklisturl check --offline` still consults the cached feed.

## Use from Python

```python
from blacklisturl.checker import Checker
from blacklisturl.blocklist import Blocklist

report = Checker(lists=[Blocklist.bundled()]).check(["http://evil.example/bad"])[0]
assert report.flagged and "phishing" in report.categories
```
