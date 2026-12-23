"""The parser, compared with nginx itself (words) and with crossplane (the tree)."""

from __future__ import annotations

import random
from pathlib import Path
from typing import Any

import crossplane
import pytest

from tests.cases import CASES
from tests.real import ask, configuration, free_port, nginx
from vhostcheck.parser import ConfigError, Directive, load


def ours(block: list[Directive]) -> list[Any]:
    return [
        [d.name, d.args, d.line, None if d.block is None else ours(d.block)]
        for d in block
        if d.name != "include"
    ]


def theirs(path: Path) -> list[Any]:
    parsed = crossplane.parse(str(path), combine=True, strict=False, check_ctx=False,
                              check_args=False)  # fmt: skip
    assert parsed["status"] == "ok", parsed["errors"]

    def plain(block: list[dict[str, Any]]) -> list[Any]:
        out = []
        for d in block:
            if d["directive"] == "#":  # a comment between a name and its bracket
                continue
            args = d["args"]
            if d["directive"] == "if":  # crossplane drops the brackets
                args = None
            else:  # and leaves \\r and \\n as they are written; nginx does not, see below
                args = [a.replace("\\r", "\r").replace("\\n", "\n") for a in args]
            inner = plain(d["block"]) if "block" in d else None
            out.append([d["directive"], args, d["line"], inner])
        return out

    return plain(parsed["config"][0]["parsed"])


def without_if(block: list[Any]) -> list[Any]:
    return [
        [n, None if n == "if" else a, line, None if b is None else without_if(b)]
        for n, a, line, b in block
    ]


def same(path: Path) -> None:
    block = load(path).root.block
    assert block is not None
    assert without_if(ours(block)) == theirs(path)


@pytest.mark.parametrize("case", CASES, ids=[c.name for c in CASES])
def test_the_same_tree_for_every_case(case: Any, tmp_path: Path) -> None:
    same(configuration(tmp_path, 80, case.weak, http=case.http))
    same(configuration(tmp_path, 80, case.fixed, http=case.fixed_http or case.http))


WORDS = ["on", "$uri", "${host}x", "'a b'", '"x;y{z}"', "/a#b", "http://x/$1", "a'b", '"it\'s"',
         '"q\\"q"', "\\.php$", "''", '"\n two lines"', "^/(.*)$", "1m"]  # fmt: skip


def test_the_same_tree_for_a_thousand_random_files(tmp_path: Path) -> None:
    rng = random.Random(7)

    def block(depth: int) -> str:
        out = []
        for _ in range(rng.randint(0, 4)):
            words = " ".join(rng.choice(WORDS) for _ in range(rng.randint(1, 3)))
            gap = rng.choice(["", " ", "\n", " # a note; with { signs\n"])
            if depth < 3 and rng.random() < 0.4:
                out.append(f"location {words} {gap}{{\n{block(depth + 1)}}}{gap}")
            else:
                out.append(f"expires {words}{gap};{gap}")
        return "\n".join(out) + "\n"

    path = tmp_path / "random.conf"
    for _ in range(1000):
        path.write_text(block(0))
        same(path)


def test_includes_are_read_where_they_stand(tmp_path: Path) -> None:
    (tmp_path / "sites").mkdir()
    (tmp_path / "sites/b.conf").write_text("server { listen 2; }")
    (tmp_path / "sites/a.conf").write_text("server { listen 1;\n include deep.inc; }")
    (tmp_path / "deep.inc").write_text("root /;")
    main = tmp_path / "nginx.conf"
    main.write_text("http { include sites/*.conf; include gone.conf; include none/*.conf; }")
    same_tree = load(main)
    roots = [d for d in same_tree.root.everything() if d.name == "root"]
    assert [(Path(r.file).name, r.line) for r in roots] == [("deep.inc", 1)]
    listens = [d.args[0] for d in same_tree.root.everything() if d.name == "listen"]
    assert listens == ["1", "2"]
    assert len(same_tree.files) == 4
    assert [m.args[0] for m in same_tree.missing] == ["gone.conf"]


@pytest.mark.parametrize(("text", "problem"), [
    ("http {", "never closed"),
    ("http { } }", "too many"),
    ("root /", "semicolon"),
    ("http { root / }", "semicolon is missing"),
    ("root 'x;", "quote"),
    (";", "nothing before"),
    ("{ }", "without a name"),
    ("include me.conf;", "never end"),
])  # fmt: skip
def test_what_nginx_would_refuse_is_refused(tmp_path: Path, text: str, problem: str) -> None:
    path = tmp_path / "me.conf"
    path.write_text(text)
    with pytest.raises(ConfigError, match=problem):
        load(path)


def test_lua_code_is_passed_over(tmp_path: Path) -> None:
    path = tmp_path / "lua.conf"
    path.write_text("location / { content_by_lua_block { if x then return {} end } root /; }")
    assert [d.name for d in load(path).root.everything()] == [
        "location", "content_by_lua_block", "root"
    ]  # fmt: skip


def test_nginx_reads_the_same_words(tmp_path: Path) -> None:
    """nginx answers with the word it read; the parser has to have read the same one."""
    rng = random.Random(11)
    pieces = ["a", "Z9", "#", "}", "{", ";", " ", "'", '"', "\\", "\\\\", "\\t", "\\.", "\\'",
              '\\"', "\\ ", "/", "~", "(", "\n"]  # fmt: skip
    words = []
    while len(words) < 400:
        text = "".join(rng.choice(pieces) for _ in range(rng.randint(1, 6)))
        quote = rng.choice(["", "'", '"'])
        # words that would end early are left out
        inside = text.replace("\\\\", "").replace("\\" + (quote or "'"), "")
        if text.replace("\\\\", "").endswith("\\") or (quote and quote in inside):
            continue
        if not quote and (set(text) & set("{; \n") or text[0] in "'\"#}"):
            continue
        words.append(quote + text + quote)
    body = "\n".join(f"location = /{n} {{ return 200 {word}; }}" for n, word in enumerate(words))
    port = free_port()
    path = configuration(tmp_path, port, body)
    ours = {
        d.args[1]: next(d.children("return")).args[1]
        for d in load(path).root.everything()
        if d.name == "location"
    }
    with nginx(path, port):
        for n, word in enumerate(words):
            assert ask(port, f"/{n}").body == ours[f"/{n}"], word
