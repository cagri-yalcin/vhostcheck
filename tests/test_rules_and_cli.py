from __future__ import annotations

import json
from pathlib import Path

import pytest

from vhostcheck.cli import main
from vhostcheck.parser import load
from vhostcheck.rules import RULES, Level, check


def codes(tmp_path: Path, server: str, http: str = "server_tokens off;") -> set[str]:
    path = tmp_path / "x.conf"
    path.write_text(f"http {{ {http}\nserver {{ {server} }} }}")
    return {f.code for f in check(load(path))}


@pytest.mark.parametrize("server", [
    "location /a { alias /srv/a; }",  # neither has a slash
    "location $is_bot { alias /srv/a/; } return 200;",  # a condition, since nginx 1.31.5
    r"location ~ ^/a/(\w+)$ { alias /srv/a/; }",
    "add_header X-Frame-Options DENY always; location / { return 200; }",
    "add_header X-Frame-Options DENY always; "
    "location / { add_header_inherit merge; add_header A b; return 200; }",
    "add_header A b; location / { add_header C d; return 200; }",  # nothing about security
    "location / { proxy_pass http://app; }",
    "location / { proxy_pass http://app$request_uri; }",
    "set $to 10.0.0.1; location / { proxy_pass http://$to; }",
    "add_header Access-Control-Allow-Origin *; return 200;",
    "add_header Access-Control-Allow-Origin https://example.com; return 200;",
    "location / { allow 10.0.0.1; deny all; return 200; }",
    "deny all; location /files/ { autoindex on; }",
    "auth_basic on; location /s { stub_status; } location ~ /\\. { deny all; } root /srv/x;",
    "location /admin { deny all; } location ~ \\.php$ { deny all; } return 200;",
    "location /admin { deny all; } location ~ ^/public/ { expires 1d; } return 200;",
    # the first pattern that fits wins, and it is locked as well
    "location /admin { deny all; } location ~ ^/admin { deny all; } "
    "location ~ \\.txt$ { expires 1d; } return 200;",
])  # fmt: skip
def test_nothing_to_report(tmp_path: Path, server: str) -> None:
    assert codes(tmp_path, server) == set()


@pytest.mark.parametrize(("server", "code"), [
    ("location ^~ /a { alias /srv/a/; }", "VC01"),
    ("add_header_inherit on; add_header X-Frame-Options DENY always; "
     "location / { add_header A b; return 200; }", "VC03"),
    ("location / { proxy_pass https://$host; }", "VC05"),
    ("location / { proxy_pass $scheme://$cookie_node/x; }", "VC05"),
    ("location ~ ^/(?<to>[\\w.]+)/ { set $a $to; proxy_pass http://$a; }", "VC05"),
    ("auth_basic x; location / { auth_basic off; autoindex on; }", "VC11"),
    ("ssl_protocols SSLv3 TLSv1.2; return 200;", "VC12"),
    ("location /admin { auth_basic x; } location ~* \\.(js|php)$ { expires 1d; } return 200;",
     "VC08"),
])  # fmt: skip
def test_reported(tmp_path: Path, server: str, code: str) -> None:
    assert codes(tmp_path, server) == {code}


def test_version_is_announced_unless_turned_off(tmp_path: Path) -> None:
    assert codes(tmp_path, "return 200;", http="") == {"VC14"}


@pytest.mark.parametrize("server", [
    "root /srv/x;", "return 200; autoindex on;", "return 200; allow 10.0.0.1;",
    "return 200; location /s { stub_status; }",
])  # fmt: skip
def test_nothing_is_claimed_about_what_a_lost_include_may_hold(tmp_path: Path, server: str) -> None:
    assert codes(tmp_path, server, http="") - {"VC14"}
    assert codes(tmp_path, f"{server} include gone.conf;", http="") == set()


def test_the_file_of_one_site_can_be_checked_alone(tmp_path: Path) -> None:
    path = tmp_path / "site.conf"
    path.write_text("upstream app { server 10.0.0.1; } server { include mime.types; root /srv/x; }")
    config = load(path)
    assert {f.code for f in check(config)} == {"VC10"} and not config.missing


def write(tmp_path: Path, text: str) -> str:
    path = tmp_path / "nginx.conf"
    path.write_text(text)
    return str(path)


def test_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    clean = "http { server_tokens off; server { return 200; } }"
    assert main([write(tmp_path, clean)]) == 0
    low = "http { server { return 200; } }"
    assert main([write(tmp_path, low)]) == 0
    assert main([write(tmp_path, low), "--fail-on", "low"]) == 1
    assert main([write(tmp_path, "http { server { root /; } }")]) == 1
    assert main([write(tmp_path, "http {")]) == 2
    assert main([str(tmp_path / "gone.conf")]) == 2
    assert "never closed" in capsys.readouterr().err


def test_what_was_not_read_is_never_called_clean(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write(tmp_path, "http { server_tokens off; include gone.conf; }")
    assert main([path]) == 2
    assert "not found, so not checked: gone.conf" in capsys.readouterr().out
    assert main([write(tmp_path, "worker_processes 1;")]) == 2
    assert "no http or server block" in capsys.readouterr().out


def test_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(tmp_path, "http { server_tokens off;\nserver {\nroot /etc; return 200; } }")
    assert main([path, "--format", "json"]) == 1
    out = json.loads(capsys.readouterr().out)
    (finding,) = out["findings"]
    assert (finding["code"], finding["level"], finding["line"]) == ("VC09", "high", 3)
    assert finding["why"] and finding["fix"] and out["files"] == [path]


def test_a_file_cannot_paint_the_terminal(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    main([write(tmp_path, "http { server { root /etc/\x1b[2J; } }")])
    assert "\x1b" not in capsys.readouterr().out


def test_every_rule_is_explained(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["--rules"]) == 0
    out = capsys.readouterr().out
    assert len(RULES) == 14 and all(code in out for code in RULES)
    assert list(Level) == sorted(Level)


def test_the_examples_say_what_the_readme_says(capsys: pytest.CaptureFixture[str]) -> None:
    examples = Path(__file__).parent.parent / "examples"
    assert main([str(examples / "weak.conf")]) == 1
    assert "2 critical, 2 high, 2 medium, 1 low" in capsys.readouterr().out
    assert main([str(examples / "fixed.conf"), "--fail-on", "low"]) == 0
