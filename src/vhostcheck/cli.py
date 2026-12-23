"""Command line."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import textwrap
import unicodedata
from collections.abc import Sequence
from pathlib import Path

from vhostcheck import __version__
from vhostcheck.parser import Config, ConfigError, load
from vhostcheck.rules import RULES, Finding, Level, check

OK, FOUND, UNCHECKED = 0, 1, 2
_COLOR = {Level.CRITICAL: "1;31", Level.HIGH: "31", Level.MEDIUM: "33", Level.LOW: "36"}


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vhostcheck",
        description="Finds security holes in nginx configurations. Reads files only.",
        epilog="exit codes: 0 nothing at --fail-on or above, 1 findings, 2 the configuration "
        "could not be read, or not all of it",
    )
    parser.add_argument("path", type=Path, nargs="?", default=Path("/etc/nginx/nginx.conf"))
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument(
        "--fail-on", choices=[level.name.lower() for level in Level], default="medium"
    )
    parser.add_argument("--rules", action="store_true", help="explain every rule")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    args = _parser().parse_args(argv)
    if args.rules:
        for rule in RULES.values():
            print(f"{rule.code}  {rule.title}\n      {rule.why}\n")
        return OK
    try:
        config = load(args.path)
    except ConfigError as exc:
        print(f"vhostcheck: {_clean(str(exc))}", file=sys.stderr)
        return UNCHECKED
    findings = check(config)
    checked = any(d.name in ("http", "server") for d in config.root.everything())
    if args.format == "json":
        _json(config, findings, checked)
    else:
        _text(config, findings, checked)
    if any(f.level >= Level[args.fail_on.upper()] for f in findings):
        return FOUND
    return UNCHECKED if config.missing or not checked else OK


def _json(config: Config, findings: list[Finding], checked: bool) -> None:
    out = {
        "files": config.files,
        "not_found": [f"{m.args[0]} ({m.place})" for m in config.missing],
        "has_http": checked,
        "findings": [
            {
                "code": f.code, "level": f.level.name.lower(), "title": f.rule.title,
                "file": f.at.file, "line": f.at.line, "evidence": f.evidence,
                "why": f.rule.why, "fix": f.fix,
            }
            for f in findings
        ],
    }  # fmt: skip
    print(json.dumps(out, indent=2))


def _text(config: Config, findings: list[Finding], checked: bool) -> None:
    color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    width = max(60, min(110, shutil.get_terminal_size().columns))

    wrap = textwrap.TextWrapper(
        width, initial_indent=" " * 10, subsequent_indent=" " * 10,
        break_on_hyphens=False, break_long_words=False,
    )  # fmt: skip

    def paint(text: str, code: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if color else text

    for f in findings:
        print(f"{paint(f'{f.level.name:8}', _COLOR[f.level])}  {f.code}  {f.rule.title}")
        for text in (f"{f.at.place}", _clean(f.evidence), f"Why: {f.rule.why}"):
            print(wrap.fill(text))
        print(f"          Fix: {_clean(f.fix)}\n")
    for lost in config.missing:
        name = _clean(f"{lost.args[0]} ({lost.place})")
        print(paint(f"not found, so not checked: {name}", "33"))
    if not checked:
        print(paint("there is no http or server block in what was read", "33"))
    count = {level: sum(f.level == level for f in findings) for level in reversed(Level)}
    files = "1 file" if len(config.files) == 1 else f"{len(config.files)} files"
    print(f"{files}: " + ", ".join(f"{n} {level.name.lower()}" for level, n in count.items()))


def _clean(text: str) -> str:
    return "".join(
        c if unicodedata.category(c) not in ("Cc", "Cf", "Cs") else repr(c)[1:-1] for c in text
    )
