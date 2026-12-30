"""Command-line interface."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TextIO

from . import __version__
from . import blocklist as blocklists
from .checker import Checker, make_session, read_inputs
from .config import ENV_VARS, SERVICES, config_path_written, load_keys
from .normalize import InvalidURL
from .report import emit, render_csv, render_json, render_table
from .services import safebrowsing, urlhaus, virustotal
from .services.base import Http, Service, ServiceError

EXIT_CLEAN = 0
EXIT_LISTED = 1
EXIT_ERROR = 2

ONLINE_SERVICES = {
    "safebrowsing": (safebrowsing.SafeBrowsing, "Google Safe Browsing v4"),
    "virustotal": (virustotal.VirusTotal, "VirusTotal v3"),
    "urlhaus": (urlhaus.UrlHaus, "abuse.ch URLhaus"),
}
ALL_SOURCES = ("local", "openphish", *ONLINE_SERVICES)


class CliError(Exception):
    """Usage problem that should be reported on stderr with exit code 2."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="blacklisturl",
        description="Check URLs against blocklists and threat-intelligence services.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        metavar="FILE",
        help="TOML key file (default: $BLACKLISTURL_CONFIG or ~/.config/blacklisturl/config.toml)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="check one or more URLs")
    check.add_argument("urls", nargs="*", metavar="URL", help="URL(s) to check")
    check.add_argument(
        "-f",
        "--file",
        action="append",
        default=[],
        metavar="FILE",
        help="read URLs from FILE, one per line or 'name<TAB>url' ('-' = stdin); repeatable",
    )
    check.add_argument("--format", choices=("table", "json", "csv"), default="table")
    check.add_argument("-o", "--output", type=Path, default=None, help="write to FILE")
    check.add_argument(
        "--sources",
        default=None,
        metavar="LIST",
        help=f"comma-separated subset of: {', '.join(ALL_SOURCES)} (default: all)",
    )
    check.add_argument(
        "--offline",
        action="store_true",
        help="use only the bundled blocklist and cached feeds (no network)",
    )
    check.add_argument("--no-local", action="store_true", help="skip the bundled blocklist")
    check.add_argument(
        "--list",
        action="append",
        default=[],
        type=Path,
        metavar="FILE",
        help="extra plain-text blocklist, one URL per line; repeatable",
    )
    check.add_argument(
        "--follow-redirects",
        action="store_true",
        help="resolve short links and check every hop of the redirect chain",
    )
    check.add_argument("--timeout", type=float, default=10.0, help="per-request seconds")
    check.add_argument("--no-color", action="store_true", help="never colourise output")
    check.add_argument("-q", "--quiet", action="store_true", help="print only flagged URLs")

    sub.add_parser("services", help="show which sources are configured")
    sub.add_parser("update", help="download the latest OpenPhish feed into the cache")

    info = sub.add_parser("info", help="show blocklist and feed statistics")
    info.add_argument("--json", action="store_true", help="machine-readable output")

    return parser


def selected_sources(spec: str | None) -> list[str]:
    if not spec:
        return list(ALL_SOURCES)
    chosen = [s.strip().lower() for s in spec.split(",") if s.strip()]
    unknown = sorted(set(chosen) - set(ALL_SOURCES))
    if unknown or not chosen:
        raise CliError(
            f"unknown source(s): {', '.join(unknown or ['(empty)'])}; "
            f"choose from {', '.join(ALL_SOURCES)}"
        )
    return [s for s in ALL_SOURCES if s in chosen]


def cmd_services(args: argparse.Namespace, out: TextIO) -> int:
    keys = load_keys(args.config)
    rows: list[tuple[str, str, bool]] = [
        ("local", "bundled blocklist (offline)", True),
        ("openphish", "OpenPhish community feed", True),
    ]
    rows += [
        (name, label, bool(getattr(keys, name))) for name, (_, label) in ONLINE_SERVICES.items()
    ]
    for name, label, ready in rows:
        emit(f"{name:<13} {label:<30} {'ready' if ready else 'no key'}", out)
    if not keys.any_configured():
        path = config_path_written()
        emit("", out)
        emit("No online services configured. Add API keys to", out)
        emit(f"  {path}", out)
        emit("or set " + ", ".join(ENV_VARS[s] for s in SERVICES) + ".", out)
    return EXIT_CLEAN


def cmd_update(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    failed = False
    for name, count, error in blocklists.refresh_feeds(Http(make_session())):
        if error:
            failed = True
            emit(f"error   {name}: {error}", err)
        else:
            emit(f"updated {name}: {count:,} URLs", out)
    return EXIT_ERROR if failed else EXIT_CLEAN


def cmd_info(args: argparse.Namespace, out: TextIO) -> int:
    local = blocklists.Blocklist.bundled()
    feed = blocklists.OpenPhish()
    loaded = feed.load(force=True)
    stats: dict[str, object] = {
        "version": __version__,
        "local": {"urls": len(local.urls), "hosts": len(local.hosts)},
        "openphish": {
            "urls": len(feed.urls) if loaded else 0,
            "cached": feed.age is not None,
            "age_seconds": round(feed.age) if feed.age is not None else None,
            "fresh": feed.fresh,
        },
    }
    if args.json:
        emit(json.dumps(stats, indent=2), out)
        return EXIT_CLEAN
    emit(f"bundled blocklist : {len(local.urls):,} URLs, {len(local.hosts):,} hosts", out)
    if loaded:
        age = f"{(feed.age or 0) / 60:.0f} min ago"
        state = "fresh" if feed.fresh else "stale"
        emit(f"openphish feed    : {len(feed.urls):,} URLs, cached {age} ({state})", out)
    else:
        emit("openphish feed    : not cached (run 'blacklisturl update')", out)
    return EXIT_CLEAN


def cmd_check(args: argparse.Namespace, out: TextIO, err: TextIO) -> int:
    urls = read_inputs(args.urls, args.file, sys.stdin)
    if not urls:
        raise CliError("no URLs given (pass URLs, -f FILE, or pipe them on stdin)")
    sources = selected_sources(args.sources)
    keys = load_keys(args.config)

    lists: list[Service] = []
    if "local" in sources and not args.no_local:
        lists.append(blocklists.Blocklist.bundled())
    if "openphish" in sources:
        feed = blocklists.OpenPhish()
        if feed.load():
            lists.append(feed)
        elif not args.offline and not args.quiet:
            emit(
                "note: OpenPhish feed not cached or stale; run 'blacklisturl update'",
                err,
            )
    for path in args.list:
        try:
            lists.append(blocklists.Blocklist.from_file(path))
        except OSError as exc:
            raise CliError(f"cannot read list {path}: {exc}") from exc

    http = Http(make_session(), args.timeout)
    services = [
        cls(http=http, key=getattr(keys, name))
        for name, (cls, _) in ONLINE_SERVICES.items()
        if name in sources and not args.offline
    ]
    reports = Checker(
        lists=lists,
        services=services,
        follow_redirects=args.follow_redirects,
        http=http,
    ).check(urls)

    if args.quiet:
        reports = [r for r in reports if r.flagged or r.errors]
    color = not args.no_color and hasattr(out, "isatty") and out.isatty()
    if args.format == "json":
        text = render_json(reports)
    elif args.format == "csv":
        text = render_csv(reports)
    else:
        text = render_table(reports, color=color)
    if args.output:
        args.output.write_text(text + "\n", encoding="utf-8")
    else:
        emit(text, out)

    invalid = [r for r in reports if "input" in r.errors]
    if invalid and not args.quiet:
        emit(f"{len(invalid)} input(s) were not valid http(s) URLs", err)
    if reports and all("input" in r.errors for r in reports):
        return EXIT_ERROR
    return EXIT_LISTED if any(r.flagged for r in reports) else EXIT_CLEAN


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    out, err = sys.stdout, sys.stderr
    try:
        if args.command == "services":
            return cmd_services(args, out)
        if args.command == "update":
            return cmd_update(args, out, err)
        if args.command == "info":
            return cmd_info(args, out)
        return cmd_check(args, out, err)
    except (CliError, InvalidURL, ServiceError, OSError) as exc:
        emit(f"error: {exc}", err)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
