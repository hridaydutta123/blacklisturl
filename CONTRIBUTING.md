# Contributing

Thanks for helping improve blacklisturl. Issues and pull requests are welcome;
bug reports with a repro command are the most useful thing you can file.

## Development setup

```sh
git clone https://github.com/hridaydutta123/blacklisturl
cd blacklisturl
python3 -m venv .venv && source .venv/bin/activate   # or: uv venv
pip install -e '.[dev]'
```

## Before you open a pull request

```sh
pytest                          # all tests, no network needed
ruff check .                    # lint
ruff format --check .           # formatting
mypy                            # strict type check
python -m mkdocs build --strict # if you touched docs/
```

CI runs exactly these steps on Python 3.11–3.14. Please add a test for any
new behaviour and keep coverage from dropping.

## Guidelines

- **Never commit API keys.** Tests must not touch the network; use the
  `FakeAdapter` in `tests/conftest.py` to serve canned responses.
- **Report, don't raise, across source boundaries.** A source that fails
  (bad key, quota, network) should surface as an error on the URL's report so
  the other sources still answer.
- **Keep lookups honest.** A host-level entry flags the whole site; only add
  those for compromises that affect the whole host. Shared platforms stay at
  exact-URL granularity.
- **Regenerate, don't hand-edit.** `src/blacklisturl/data/blocklist.json.gz`
  and `data/BLOCKLIST_STATS.md` come from `scripts/build_blocklist.py`.
- Update `CHANGELOG.md` under an `Unreleased` heading.

## Adding an online source

1. Create `src/blacklisturl/services/<name>.py` with a class that has a
   `name` attribute and a `check(urls) -> list[Verdict | ServiceError]`
   method (one entry per input URL, in order).
2. Register it in `ONLINE_SERVICES` in `src/blacklisturl/cli.py` and add its
   key to `config.SERVICES` / `ENV_VARS`.
3. Add tests with a fake route, and a row in the README's source table.

## Security reports

Please do not open public issues for vulnerabilities — see
[SECURITY.md](SECURITY.md).
