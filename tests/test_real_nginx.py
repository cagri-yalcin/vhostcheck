"""Every rule against a real nginx: the hole is there, and the repair closes it."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from tests import cases, real
from tests.cases import CASES, Case
from vhostcheck.parser import load
from vhostcheck.rules import RULES, check


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    files = {
        "site/page.txt": "WELCOME", "site/secret.txt": "PASSWORD=hunter2",
        "site/static/logo.svg": "<svg/>", "site/admin/users.txt": "ADMIN ONLY",
        "site/.git/config": '[remote "origin"]',
    }  # fmt: skip
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    return tmp_path


@pytest.fixture(scope="session")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> Path:
    where = tmp_path_factory.mktemp("tls")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost",
         "-days", "2", "-keyout", where / "key.pem", "-out", where / "cert.pem"],
        check=True, capture_output=True,
    )  # fmt: skip
    return where


@pytest.mark.parametrize("case", CASES, ids=[f"{c.code} {c.name}" for c in CASES])
def test_the_hole_is_real_and_the_repair_closes_it(
    case: Case, folder: Path, certificate: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in ("cert.pem", "key.pem"):
        (folder / name).write_bytes((certificate / name).read_bytes())
    repaired_http = case.http if case.fixed_http is None else case.fixed_http

    with real.inner_server() as (inner, _):
        ask = real.ask
        monkeypatch.setattr(
            cases, "ask",
            lambda port, target, **h: ask(
                port, target.replace("@INNER", str(inner)),
                **{k: v.replace("@INNER", str(inner)) for k, v in h.items()},
            ),
        )  # fmt: skip
        seen = {}
        for state, body, http in (
            ("weak", case.weak, case.http),
            ("fixed", case.fixed, repaired_http),
        ):
            port = real.free_port()
            path = real.configuration(
                folder, port, body.replace("@INNER", str(inner)), http=http, listen=case.listen
            )
            with real.nginx(path, port):
                hole = case.hole(port)
            seen[state] = (hole, case.code in {f.code for f in check(load(path))})
    assert seen == {"weak": (True, True), "fixed": (False, False)}  # (hole, finding)


def test_every_rule_is_proven() -> None:
    assert {c.code for c in CASES} == set(RULES)


@pytest.mark.parametrize("line", ["proxy_pass http://127.0.0.1:@INNER$uri;",
    "proxy_set_header X-Path a$uri; proxy_pass http://127.0.0.1:@INNER;"])  # fmt: skip
def test_the_server_behind_nginx_receives_a_header_from_a_link(folder: Path, line: str) -> None:
    link = "/%20HTTP/1.1%0d%0aX-Admin:%201%0d%0aY:"
    with real.inner_server() as (inner, seen):
        for body in (line, line.replace("$uri", "$request_uri")):
            port = real.free_port()
            path = real.configuration(
                folder, port, f"location / {{ {body.replace('@INNER', str(inner))} }}"
            )
            with real.nginx(path, port):
                real.ask(port, link)
            found = "VC02" in {f.code for f in check(load(path))}
            assert ("X-Admin: 1" in seen.pop()) == found == ("$uri" in body)


@pytest.mark.parametrize("body", [
    "rewrite ^/(.*)$ https://example.com/$1 permanent;",
    "return 200 $uri;",
    "location ~ ^/(.*)$ { return 302 https://example.com/$1; }",
    "return 302 https://example.com/$arg_next;",
    "location = /old { return 301 https://example.com$uri; }",
])  # fmt: skip
def test_what_looks_dangerous_and_is_not(folder: Path, body: str) -> None:
    port = real.free_port()
    path = real.configuration(folder, port, body)
    with real.nginx(path, port):
        assert not cases.cookie(port)
        assert ask_cookie_in_query(port) is None
    assert "VC02" not in {f.code for f in check(load(path))}


def ask_cookie_in_query(port: int) -> str | None:
    return real.ask(port, "/?next=%0d%0aSet-Cookie:%20a=1").header("Set-Cookie")


def _version() -> tuple[int, ...]:
    text = subprocess.run([real.NGINX, "-v"], capture_output=True, text=True).stderr
    return tuple(int(n) for n in text.split("nginx/")[1].split()[0].split("."))


@pytest.mark.skipif(_version() < (1, 29, 3), reason="add_header_inherit came with nginx 1.29.3")
@pytest.mark.parametrize(("setting", "lost"), [("merge", False), ("on", True)])
def test_merge_keeps_the_headers(folder: Path, setting: str, lost: bool) -> None:
    port = real.free_port()
    body = (
        f"add_header_inherit {setting}; add_header X-Frame-Options DENY always; "
        "location / { add_header Cache-Control no-store; return 200 ok; }"
    )
    path = real.configuration(folder, port, body)
    with real.nginx(path, port):
        assert (real.ask(port, "/").header("X-Frame-Options") is None) == lost
    assert ("VC03" in {f.code for f in check(load(path))}) == lost
