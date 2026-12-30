"""Output rendering: aligned tables, JSON, CSV."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Sequence
from typing import Any, TextIO

from .services.base import Report

FLAGGED = "LISTED"
CLEAN = "clean"
ERROR = "error"
COLORS = {FLAGGED: "31;1", CLEAN: "32", ERROR: "33"}
MAX_URL_WIDTH = 72


def status_of(report: Report) -> str:
    if report.flagged:
        return FLAGGED
    if report.errors and not report.verdicts:
        return ERROR
    return CLEAN


MAX_ERROR_WIDTH = 120


def _short(message: str) -> str:
    if len(message) <= MAX_ERROR_WIDTH:
        return message
    return message[: MAX_ERROR_WIDTH - 1] + "…"


def _paint(text: str, code: str, color: bool) -> str:
    return f"\033[{code}m{text}\033[0m" if color else text


def render_table(reports: Sequence[Report], *, color: bool = False) -> str:
    width = min(max((len(r.url) for r in reports), default=4), MAX_URL_WIDTH)
    lines = [f"{'URL':<{width}}  {'STATUS':<6}  DETAIL", "-" * (width + 8 + 6)]
    for report in reports:
        status = status_of(report)
        shown = report.url
        if len(shown) > width:
            shown = shown[: width - 1] + "…"
        details = " | ".join(f"{v.service}: {v.detail}" for v in report.verdicts)
        pad = " " * width
        lines.append(f"{shown:<{width}}  {_paint(status, COLORS[status], color):<6}  {details}")
        for service, message in report.errors.items():
            msg = f"{pad}  {'':<6}  " + _paint(
                service + ": error: " + _short(message), COLORS[ERROR], color
            )
            lines.append(f"{msg}")
        if report.hops:
            lines.append(f"{pad}  {'':<6}  -> {report.hops[-1]}")
    return "\n".join(lines)


def render_json(reports: Sequence[Report], *, pretty: bool = True) -> str:
    payload: dict[str, Any] = {
        "flagged": any(r.flagged for r in reports),
        "checked": len(reports),
        "results": [r.to_dict() for r in reports],
    }
    return json.dumps(payload, indent=2 if pretty else None, ensure_ascii=False)


def render_csv(reports: Sequence[Report]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(
        [
            "url",
            "canonical",
            "host",
            "status",
            "sources",
            "categories",
            "errors",
            "final_url",
        ]
    )
    for report in reports:
        writer.writerow(
            [
                report.url,
                report.canonical,
                report.host,
                status_of(report),
                ";".join(v.service for v in report.verdicts if v.flagged),
                ";".join(report.categories),
                ";".join(f"{service}={message}" for service, message in report.errors.items()),
                report.hops[-1] if report.hops else "",
            ]
        )
    return buf.getvalue()


def emit(text: str, stream: TextIO) -> None:
    if text:
        stream.write(text)
        if not text.endswith("\n"):
            stream.write("\n")
