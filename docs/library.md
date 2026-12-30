# Using blacklisturl as a library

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

report.url  # "http://www.babinet.cz/index.html"
report.canonical  # normalised form
report.host  # "www.babinet.cz"
report.flagged  # True
report.categories  # ["phishing"]
report.errors  # {} — unless a source failed
report.to_dict()  # JSON-friendly dict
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

keys = load_keys()  # env > TOML > legacy apikeys.txt
keys.safebrowsing  # str | None
```
