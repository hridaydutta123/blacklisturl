# CLI reference

`blacklisturl` is a single binary-like Python package; everything goes
through one command with sub-commands:

```
blacklisturl check URL [URL ...] [-f FILE] [--format table|json|csv]
    [-o FILE] [--sources LIST] [--offline] [--no-local] [--list FILE]
    [--follow-redirects] [--timeout SECS] [--no-color] [-q]
blacklisturl services
blacklisturl update
blacklisturl info [--json]
blacklisturl --version
blacklisturl --config FILE ...
```

## `check`

Check one or more URLs, from arguments, from files (`-f`, repeatable, `-` for
stdin), or piped on stdin. Plain lines and `name<TAB>url` lines are both
accepted.

| Option | Meaning |
|---|---|
| `-f FILE` | Read URLs from FILE (one per line, `name<TAB>url` also OK; `-` = stdin) |
| `--format` | `table` (default), `json`, `csv` |
| `-o FILE` | Write the report to FILE instead of stdout |
| `--sources` | Comma-separated subset of `local,openphish,safebrowsing,virustotal,urlhaus` |
| `--offline` | Never touch the network; still uses cached feeds |
| `--no-local` | Skip the bundled blocklist |
| `--list FILE` | Extra plain-text blocklist (one URL per line), repeatable |
| `--follow-redirects` | Resolve short links and check every hop (opt-in network) |
| `--timeout` | Seconds per request (default: 10) |
| `--no-color` | Never colourise table output |
| `-q, --quiet` | Print only flagged/errored URLs |

Exit codes: `0` nothing flagged, `1` at least one listed, `2` error.

## `services`

Shows which sources are configured and ready:

```console
$ blacklisturl services
local         bundled blocklist (offline)    ready
openphish     OpenPhish community feed       ready (300 URLs cached)
safebrowsing  Google Safe Browsing v4        ready
virustotal    VirusTotal v3                  no key
urlhaus       abuse.ch URLhaus               no key
```

When no online keys are configured, it prints where to add them
(`~/.config/blacklisturl/config.toml` or `BLACKLISTURL_*` environment
variables — see [sources](sources.md)).

## `update`

Downloads the OpenPhish community feed into `~/.cache/blacklisturl/` (or
`$BLACKLISTURL_CACHE`) so `check` can consult it offline.

```console
$ blacklisturl update
updated openphish: 300 URLs
```

## `info`

Bundled-blocklist statistics and feed freshness:

```console
$ blacklisturl info --json
{"version": "1.0.0", "local": {"urls": 135076, "hosts": 2122},
 "openphish": {"urls": 300, "cached": true, "age_seconds": 0, "fresh": true}}
```

## Output formats

`table` is colourised on a TTY. `csv` has columns
`url,canonical,host,status,sources,categories,errors,final_url`.
`json` returns `{"flagged": bool, "checked": n, "results": [...]}` with one
verdict per source (service, flagged, detail, categories), any per-service
errors, and the redirect chain when `--follow-redirects` was used.
