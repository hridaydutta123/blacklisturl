# Contributing

Issues and pull requests are welcome. Bug reports with a repro command are the
most useful thing you can file.

## Development setup

```sh
git clone https://github.com/hridaydutta123/blacklisturl
cd blacklisturl
python3 -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'
```

## Before you open a pull request

```sh
pytest                          # all tests, no network needed
ruff check .                    # lint
ruff format --check .           # formatting
mypy                            # strict type check
python -m mkdocs build --strict # docs
```

CI runs these steps on Python 3.11–3.14. Add a test for new behaviour and
keep coverage from dropping.

Never commit API keys — use the `FakeAdapter` in `tests/conftest.py` to serve
canned responses instead. Keep host-level entries whole-site only; shared
platforms stay at exact-URL granularity. `src/blacklisturl/data/blocklist.json.gz`
and `data/BLOCKLIST_STATS.md` come from `scripts/build_blocklist.py` — never
hand-edit them.

See [CONTRIBUTING.md](https://github.com/hridaydutta123/blacklisturl/blob/main/CONTRIBUTING.md) for the full guide, and
[SECURITY.md](security.md) for how to report vulnerabilities privately.
