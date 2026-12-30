# About

`blacklisturl` is a command-line tool and Python library for checking URLs
against blocklists and threat-intelligence services.

## What it does

- Bundles a blocklist of 135,076 canonicalised defacement/phishing URLs plus
  2,122 defaced hosts, so it is useful with no network and no keys.
- Queries Google Safe Browsing v4, VirusTotal v3 and abuse.ch URLhaus when you
  provide (free) API keys.
- Caches the OpenPhish community phishing feed locally.
- Canonicalises URLs before lookup, so trivial differences do not defeat it.
- Emits table, JSON or CSV output; returns distinct exit codes for scripting.

## Design goals

1. **Useful offline.** No key should be required to get a verdict.
2. **One verdict per URL.** Every source's opinion is shown, never hidden.
3. **Failures are data, not exceptions.** A bad key or a quota error is
   reported on the URL and the run continues.
4. **Fast enough to batch.** ~44k URLs/s against the bundled blocklist.
5. **Typed and tested.** `mypy --strict`, 106 tests, no network in CI.

## Project layout

```
src/blacklisturl/        package (checker, blocklist, services, cli, config, report)
tests/                   pytest suite, no network (FakeAdapter)
docs/                    MkDocs site
scripts/                 build_blocklist.py
bench/                   bench.py (reproducible measurements)
examples/                runnable scripts
data/                    research corpus used to build the blocklist
```

## License

[MIT](https://github.com/hridaydutta123/blacklisturl/blob/main/LICENSE).
Only the code is MIT-licensed; the files in `data/` are research data carried
as-is.
