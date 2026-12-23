"""Reads an nginx configuration the way nginx does, includes and all."""

from __future__ import annotations

import glob
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

#: Shipped with nginx. They hold tables of names, nothing that a rule looks at.
_SHIPPED = {"mime.types", "fastcgi_params", "fastcgi.conf", "scgi_params", "uwsgi_params"}


class ConfigError(Exception):
    pass


@dataclass
class Directive:
    name: str
    args: list[str]
    file: str
    line: int
    parent: Directive | None = None
    block: list[Directive] | None = None  # None: a line that ends in ";"

    # ---- moving around ------------------------------------------------------

    def children(self, *names: str) -> Iterator[Directive]:
        for child in self.block or []:
            if not names or child.name in names:
                yield child

    def everything(self) -> Iterator[Directive]:
        for child in self.block or []:
            yield child
            yield from child.everything()

    def ancestors(self) -> Iterator[Directive]:
        node = self.parent
        while node is not None:
            yield node
            node = node.parent

    def nearest(self, name: str) -> Directive | None:
        """The block around this directive with that name."""
        return next((a for a in self.ancestors() if a.name == name), None)

    def effective(self, *names: str) -> list[Directive]:
        """What counts inside this block. A level that sets one of them replaces all above it."""
        for level in (self, *self.ancestors()):
            if found := list(level.children(*names)):
                return found
        return []

    @property
    def place(self) -> str:
        return f"{self.file}:{self.line}"

    def __str__(self) -> str:
        return " ".join([self.name, *self.args])


@dataclass
class Token:
    text: str
    line: int
    quoted: bool = False


def tokens(text: str) -> Iterator[Token]:
    """Words, ``{``, ``}`` and ``;``. Quotes and ``#`` mean something only where a word starts."""
    at, line, end = 0, 1, len(text)
    while at < end:
        c = text[at]
        if c == "\n":
            line += 1
            at += 1
        elif c.isspace():
            at += 1
        elif c == "#":
            while at < end and text[at] != "\n":
                at += 1
        elif c in "{};":
            yield Token(c, line)
            at += 1
        elif c in "'\"":
            start, word = line, []
            at += 1
            while True:
                if at >= end:
                    raise ConfigError(f"line {start}: the quote is never closed")
                if text[at] == "\\" and at + 1 < end:
                    word.append(_escape(text[at + 1]))
                    line += text[at + 1] == "\n"
                    at += 2
                    continue
                if text[at] == c:
                    at += 1
                    break
                line += text[at] == "\n"
                word.append(text[at])
                at += 1
            yield Token("".join(word), start, quoted=True)
        else:
            start, word = line, []
            while at < end and not text[at].isspace() and text[at] not in ";{":
                if text[at] == "\\" and at + 1 < end:
                    word.append(_escape(text[at + 1]))
                    line += text[at + 1] == "\n"
                    at += 2
                    continue
                if text[at] == "$" and text[at + 1 : at + 2] == "{":  # ${name} is no block
                    word.append("${")
                    at += 2
                    continue
                word.append(text[at])
                at += 1
            yield Token("".join(word), start)


def _escape(c: str) -> str:
    # nginx removes the backslash in front of quotes and itself, and keeps it elsewhere.
    if c in "\"'\\":
        return c
    return {"t": "\t", "r": "\r", "n": "\n"}.get(c, "\\" + c)


@dataclass
class Config:
    root: Directive
    files: list[str] = field(default_factory=list)
    #: Includes that point at nothing: what they held was not checked.
    missing: list[Directive] = field(default_factory=list)

    def complete(self, block: Directive) -> bool:
        """False if a lost include could have added something that counts in this block."""
        around = [block, *block.ancestors()]
        return not any(m.parent is a for m in self.missing for a in around)


def load(path: Path) -> Config:
    config = Config(Directive("main", [], str(path), 0, block=[]))
    config.root.block = []
    _read(path, config.root, config, path.parent, depth=0)
    return config


def _read(path: Path, parent: Directive, config: Config, base: Path, depth: int) -> None:
    if depth > 20:
        raise ConfigError(f"{path}: the includes never end")
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror}") from exc
    config.files.append(str(path))
    try:
        stream = iter(list(tokens(text)))
        _block(stream, parent, str(path), config, base, depth, top=True)
    except ConfigError as exc:
        raise ConfigError(
            str(exc) if str(exc).startswith(str(path)) else f"{path}: {exc}"
        ) from None


def _block(
    stream: Iterator[Token], parent: Directive, file: str, config: Config, base: Path, depth: int,
    *, top: bool = False,
) -> None:  # fmt: skip
    words: list[Token] = []
    assert parent.block is not None
    for token in stream:
        special = not token.quoted and token.text in ("{", "}", ";")
        if not special:
            words.append(token)
            continue
        if token.text == "}":
            if words:
                raise ConfigError(f"line {token.line}: a semicolon is missing before the brace")
            if top:
                raise ConfigError(f"line {token.line}: a brace too many")
            return
        if not words:
            if token.text == ";":
                raise ConfigError(f"line {token.line}: a semicolon with nothing before it")
            raise ConfigError(f"line {token.line}: a block without a name")
        name, *rest = words
        words = []
        found = Directive(name.text, [w.text for w in rest], file, name.line, parent)
        parent.block.append(found)
        if token.text == "{":
            found.block = []
            if found.name.endswith("_by_lua_block"):
                _skip(stream)
            else:
                _block(stream, found, file, config, base, depth)
        elif found.name == "include" and found.args:
            _include(found, parent, config, base, depth)
    if words:
        raise ConfigError(f"line {words[0].line}: {words[0].text} never ends with a semicolon")
    if not top:
        raise ConfigError(f"line {parent.line}: the block {parent.name} is never closed")


def _skip(stream: Iterator[Token]) -> None:
    depth = 1
    for token in stream:
        if not token.quoted:
            depth += {"{": 1, "}": -1}.get(token.text, 0)
        if depth == 0:
            return


def _include(found: Directive, parent: Directive, config: Config, base: Path, depth: int) -> None:
    pattern = found.args[0]
    target = Path(pattern)
    names = sorted(glob.glob(str(target if target.is_absolute() else base / target)))
    if target.name in _SHIPPED:
        return
    if not names and not glob.has_magic(pattern):
        config.missing.append(found)
    for name in names:
        _read(Path(name), parent, config, base, depth + 1)
