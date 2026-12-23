"""The rules. tests/test_real_nginx.py shows each hole, and that the fix closes it."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from enum import IntEnum

from vhostcheck.parser import Config, Directive


class Level(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True)
class Finding:
    code: str
    level: Level
    at: Directive
    evidence: str
    fix: str

    @property
    def rule(self) -> Rule:
        return RULES[self.code]


Check = Callable[[Config], Iterator[Finding]]


@dataclass(frozen=True)
class Rule:
    code: str
    title: str
    why: str
    check: Check


RULES: dict[str, Rule] = {}


def rule(code: str, title: str, why: str) -> Callable[[Check], Check]:
    def add(check: Check) -> Check:
        RULES[code] = Rule(code, title, why, check)
        return check

    return add


def check(config: Config) -> list[Finding]:
    seen = set()
    findings = []
    for entry in RULES.values():
        for finding in entry.check(config):
            key = (finding.code, finding.at.place, finding.evidence)
            if key not in seen:
                seen.add(key)
                findings.append(finding)
    return sorted(findings, key=lambda f: (-f.level, f.code, f.at.file, f.at.line))


# ---- helpers ---------------------------------------------------------------


def servers(config: Config) -> Iterator[Directive]:
    for d in config.root.everything():
        if d.name == "server" and d.block is not None and d.parent and d.parent.name != "upstream":
            yield d


def all_of(config: Config, *names: str) -> Iterator[Directive]:
    return (d for d in config.root.everything() if d.name in names)


def modifier(location: Directive) -> tuple[str, str]:
    """``location ^~ /x`` -> ("^~", "/x"); ``location ~*\\.php$`` is allowed as well."""
    if len(location.args) == 2:
        return location.args[0], location.args[1]
    text = location.args[0] if location.args else ""
    match = re.match(r"(=|\^~|~\*|~)(.+)", text)
    return (match.group(1), match.group(2)) if match else ("", text)


def variables(text: str) -> set[str]:
    return set(re.findall(r"\$\{?(\w+)\}?", text))


def fixed_uri(d: Directive) -> bool:
    """Inside ``location = /x`` the address has only one value."""
    location = d.nearest("location")
    return location is not None and modifier(location)[0] == "="


def restricts(block: Directive) -> bool:
    """Does this block itself keep people out?"""
    if any(d.args == ["all"] for d in block.children("deny")):
        return True
    if any(d.args and d.args[0] != "off" for d in block.children("auth_basic", "auth_request")):
        return True
    return any(d.args and re.fullmatch(r"4\d\d|444", d.args[0]) for d in block.children("return"))


def restricted(block: Directive) -> bool:
    if any(d.args == ["all"] for d in block.effective("allow", "deny") if d.name == "deny"):
        return True
    for name in ("auth_basic", "auth_request"):
        if any(d.args and d.args[0] != "off" for d in block.effective(name)):
            return True
    return restricts(block)


def _open(config: Config, block: Directive) -> bool:
    return not restricted(block) and config.complete(block)


SECURITY_HEADERS = {
    "strict-transport-security", "content-security-policy", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
}  # fmt: skip


# ---- the rules -------------------------------------------------------------


@rule(
    "VC01", "Files next to the folder can be read",
    "The location has no slash at its end and the alias has one. /static../ then leaves the "
    "folder by one step, and everything beside it is served: backups, sources, passwords.",
)  # fmt: skip
def alias_traversal(config: Config) -> Iterator[Finding]:
    for location in all_of(config, "location"):
        kind, path = modifier(location)
        if kind not in ("", "^~") or path.endswith("/") or path[:1] in ("@", "$"):
            continue
        for alias in location.children("alias"):
            if alias.args and alias.args[0].endswith("/"):
                yield Finding(
                    "VC01", Level.CRITICAL, alias, f"location {path} with alias {alias.args[0]}",
                    f"location {path}/ {{ alias {alias.args[0]}; }}",
                )  # fmt: skip


@rule(
    "VC02", "A link can add headers",
    "nginx has decoded this value. A line break in the link (%0d%0a) ends the header it is "
    "written to, and what follows becomes a header of its own, such as Set-Cookie.",
)  # fmt: skip
def header_injection(config: Config) -> Iterator[Finding]:
    for d in all_of(
        config, "return", "rewrite", "add_header", "proxy_set_header", "proxy_pass"
    ):  # fmt: skip
        if d.name == "return":
            if len(d.args) == 2 and not re.fullmatch(r"30[12378]", d.args[0]):
                continue
            text = d.args[-1] if d.args else ""
        elif d.name == "rewrite":
            text = d.args[1] if len(d.args) > 1 else ""
            leaves = text.startswith(("http://", "https://", "$scheme"))
            if not leaves and d.args[2:] not in (["redirect"], ["permanent"]):
                continue  # stays inside the server
        else:
            text = " ".join(d.args[1:] if d.name != "proxy_pass" else d.args)
        for name in sorted(variables(text)):
            if name.isdigit() and d.name == "rewrite":
                continue  # nginx encodes its own groups again
            if _decoded(d, name):
                yield Finding(
                    "VC02", Level.HIGH, d, f"{d} uses the decoded ${name}",
                    "Use $request_uri, which nginx leaves encoded, or a group that cannot match "
                    r"a line break: [^/\r\n]*",
                )  # fmt: skip


def _decoded(at: Directive, name: str, depth: int = 0) -> bool:
    if name in ("uri", "document_uri"):
        return not fixed_uri(at)
    group = _group(at, name)
    if group is not None:
        classes = re.findall(r"\[\^((?:\\.|[^\]])*)\]", group)
        return any(not re.search(r"\\[nsRv]|\n", c) for c in classes) or bool(
            re.search(r"\\[sWD]", re.sub(r"\[(?:\\.|[^\]])*\]", "", group))
        )
    return depth < 6 and any(
        _decoded(d, inner, depth + 1) for d in _set(at, name) for inner in variables(d.args[1])
    )


def _set(at: Directive, name: str) -> Iterator[Directive]:
    """Where the variable gets its value, in the blocks around."""
    for level in at.ancestors():
        for d in level.children("set"):
            if len(d.args) == 2 and d.args[0].strip("${}") == name:
                yield d


def _group(at: Directive, name: str) -> str | None:
    """The part of the location's pattern that fills $1 or $name."""
    location = at.nearest("location")
    if location is None or modifier(location)[0] not in ("~", "~*"):
        return None
    pattern, number = modifier(location)[1], 0
    for match in re.finditer(r"\\.|\[(?:\\.|[^\]])*\]|\((\?P?<(\w+)>|\?)?", pattern):
        if not match.group().startswith("("):
            continue
        if match.group(1) == "?":
            continue
        number += 1
        if name in (str(number), match.group(2)):
            return _until_closed(pattern[match.end() :])
    return None


def _until_closed(text: str) -> str:
    depth = 0
    for match in re.finditer(r"\\.|\[(?:\\.|[^\]])*\]|[()]", text):
        if match.group() == "(":
            depth += 1
        elif match.group() == ")":
            if depth == 0:
                return text[: match.start()]
            depth -= 1
    return text


@rule(
    "VC03", "Security headers are lost here",
    "add_header in an inner block replaces every add_header above it. The page looks protected, "
    "and the answers of this block go out without the headers.",
)  # fmt: skip
def lost_headers(config: Config) -> Iterator[Finding]:
    for block in config.root.everything():
        own = list(block.children("add_header"))
        if block.block is None or not own or block.parent is None:
            continue
        inherit = block.effective("add_header_inherit")
        if inherit and inherit[-1].args == ["merge"]:
            continue
        above = {
            d.args[0].lower(): d.args[0]
            for d in block.parent.effective("add_header")
            if d.args and d.args[0].lower() in SECURITY_HEADERS
        }
        for d in own:
            above.pop(d.args[0].lower() if d.args else "", None)
        if above:
            yield Finding(
                "VC03", Level.MEDIUM, own[0],
                f"{block} sets {own[0].args[0]} and loses {', '.join(sorted(above.values()))}",
                "Repeat them in this block (an include file helps), or write "
                "add_header_inherit merge; with nginx 1.29.3 or newer.",
            )  # fmt: skip


@rule(
    "VC04", "Security headers are missing on error pages",
    "Without the word always, nginx adds a header only to answers such as 200 and 301. "
    "Error pages, which often repeat what was asked for, go out without it.",
)  # fmt: skip
def without_always(config: Config) -> Iterator[Finding]:
    for d in all_of(config, "add_header"):
        if d.args and d.args[0].lower() in SECURITY_HEADERS and d.args[-1] != "always":
            yield Finding("VC04", Level.LOW, d, f"{d.args[0]} without always", f"{d} always;")


_FROM_VISITOR = re.compile(r"arg_\w+|args|query_string|http_\w+|cookie_\w+|host")


@rule(
    "VC05", "Visitors choose the server that nginx asks",
    "The name of the server behind proxy_pass comes from the request. Anybody can send nginx to "
    "machines that only it can reach, such as an internal panel or the metadata of the cloud.",
)  # fmt: skip
def open_proxy(config: Config) -> Iterator[Finding]:
    for d in all_of(config, "proxy_pass"):
        # The address begins with a slash or a question mark: the name of the server ends there.
        address = re.sub(r"\$\{?(request_uri|uri|document_uri)\b", "/", " ".join(d.args[:1]))
        match = re.match(r"(?:\w+://|\$\w+://)?([^/]*)", address)
        for name in sorted(variables(match.group(1) if match else "")):
            source = _origin(d, name)
            if source:
                yield Finding(
                    "VC05", Level.CRITICAL if source != "$host" else Level.HIGH, d,
                    f"{d} takes the server from {source}",
                    "Name the server, or choose it with a map that lists the allowed ones.",
                )  # fmt: skip


def _origin(at: Directive, name: str, depth: int = 0) -> str | None:
    """Follows ``set``; a map is taken as a list of allowed values."""
    if _FROM_VISITOR.fullmatch(name):
        return f"${name}"
    group = _group(at, name)
    if group is not None:
        wide = re.search(r"\[|\\[wWSD]|(?<!\\)\.", group)
        return "the address" if wide else None
    if depth < 6:
        for d in _set(at, name):
            for inner in sorted(variables(d.args[1])):
                if origin := _origin(d, inner, depth + 1):
                    return origin
    return None


@rule(
    "VC06", "Any website may read answers meant for a signed-in visitor",
    "Access-Control-Allow-Origin repeats the site that asks. Together with "
    "Access-Control-Allow-Credentials, every page a visitor opens can read your site as them.",
)  # fmt: skip
def open_cors(config: Config) -> Iterator[Finding]:
    for d in all_of(config, "add_header"):
        if len(d.args) < 2 or d.args[0].lower() != "access-control-allow-origin":
            continue
        names = variables(d.args[1])
        reason = None
        if "http_origin" in names:
            reason = _guard(d)
        for name in names - {"http_origin"}:
            reason = reason or _loose_map(config, name)
        if reason:
            assert d.parent is not None
            secret = any(
                h.args[:1] and h.args[0].lower() == "access-control-allow-credentials"
                for h in d.parent.children("add_header")
            )
            yield Finding(
                "VC06", Level.HIGH if secret else Level.MEDIUM, d, reason,
                "List the sites in a map, with the whole address: "
                '~^https://(www\\.)?example\\.com$ $http_origin;',
            )  # fmt: skip


def _guard(d: Directive) -> str | None:
    around = next((a for a in d.ancestors() if a.name == "if"), None)
    if around is None or "$http_origin" not in " ".join(around.args):
        return "every origin is repeated"
    words = " ".join(around.args).strip("() ").split()
    if len(words) == 3 and words[1] in ("~", "~*"):
        return _loose(words[2])
    return None


def _loose(pattern: str) -> str | None:
    if not pattern.endswith("$"):
        return f"the pattern {pattern} has no end: example.com.evil.net fits as well"
    if not pattern.startswith("^"):
        return f"the pattern {pattern} has no beginning: evil-example.com fits as well"
    return None


def _loose_map(config: Config, name: str) -> str | None:
    for d in all_of(config, "map"):
        if len(d.args) == 2 and d.args[0] == "$http_origin" and d.args[1] == f"${name}":
            for entry in d.children():
                if entry.args != ["$http_origin"]:
                    continue
                if entry.name == "default":
                    return "the default of the map repeats every origin"
                if entry.name.startswith("~") and (why := _loose(entry.name.lstrip("~*"))):
                    return why
    return None


@rule(
    "VC07", "allow without deny lets everybody in",
    "allow does not forbid the others. Without deny all, the list has no effect.",
)  # fmt: skip
def allow_without_deny(config: Config) -> Iterator[Finding]:
    for block in config.root.everything():
        allowed = [d for d in block.children("allow") if d.args != ["all"]]
        shut = any(d.args == ["all"] for d in block.children("deny"))
        if allowed and not shut and config.complete(block):
            yield Finding(
                "VC07", Level.HIGH, allowed[0], f"{block} has {allowed[0]} and no deny all",
                "Add deny all; after the last allow.",
            )  # fmt: skip


_ENDINGS = (
    "php", "html", "js", "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "json", "txt", "pdf",
    "zip", "woff2", "xml", "webp", "map",
)  # fmt: skip


@rule(
    "VC08", "Another location goes around the lock",
    "nginx prefers a matching pattern (~) to a plain path. A file whose name fits the pattern is "
    "answered there, where the lock does not apply.",
)  # fmt: skip
def bypassed_lock(config: Config) -> Iterator[Finding]:
    for server in servers(config):
        locations = list(server.children("location"))
        patterns = [x for x in locations if modifier(x)[0] in ("~", "~*")]
        for locked in locations:
            kind, path = modifier(locked)
            if kind != "" or path == "/" or path[:1] in ("@", "$") or not restricts(locked):
                continue
            for number, open_one in enumerate(patterns):
                name = _reaches(patterns[: number + 1], path)
                if name and not restricted(open_one):
                    yield Finding(
                        "VC08", Level.HIGH, locked,
                        f"{name} is answered by {open_one} (line {open_one.line})",
                        f"location ^~ {path} {{ ... }}, and repeat inside it what the pattern "
                        "is needed for.",
                    )  # fmt: skip


def _reaches(patterns: list[Directive], path: str) -> str | None:
    """A name below ``path`` that the last pattern gets, and none before it."""
    base = path.rstrip("/") + "/x"
    for name in (base, *(f"{base}.{ending}" for ending in _ENDINGS)):
        hits = [_matches(p, name) for p in patterns]
        if hits[-1] and not any(hits[:-1]):
            return name
    return None


def _matches(location: Directive, path: str) -> bool:
    kind, pattern = modifier(location)
    try:
        return re.search(pattern, path, re.I if kind == "~*" else 0) is not None
    except re.error:
        return False


@rule(
    "VC09", "The whole folder of the system is the website",
    "Everything the nginx user may read can be asked for by name, configuration included. "
    "(With nginx 1.31.11 or newer, root / means the folder of nginx itself, often /etc/nginx.)",
)  # fmt: skip
def root_too_high(config: Config) -> Iterator[Finding]:
    system = r"/|/(etc|home|root|var|usr|opt|srv|proc|sys)/?|/etc/.*"
    for d in all_of(config, "root"):
        if d.args and re.fullmatch(system, d.args[0]) and d.args[0].rstrip("/") != "/srv":
            yield Finding(
                "VC09", Level.HIGH, d, str(d), "Give the website a folder that holds nothing else."
            )


_DYNAMIC = ("proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass", "return")


@rule(
    "VC10", "Hidden files are served",
    "Nothing keeps names that begin with a dot away. A forgotten .git gives away the source, "
    ".env the passwords.",
)  # fmt: skip
def hidden_files(config: Config) -> Iterator[Finding]:
    for server in servers(config):
        roots = server.effective("root")
        locations = list(server.children("location"))
        plain = [x for x in locations if modifier(x) in (("", "/"), ("^~", "/"))]
        if not roots or any(server.children(*_DYNAMIC)) or not config.complete(server):
            continue
        if plain and any(plain[0].children(*_DYNAMIC)):
            continue
        guards = [x for x in locations if modifier(x)[0] in ("~", "~*") and restricts(x)]
        if not any(_matches(x, "/.git/config") for x in guards):
            yield Finding(
                "VC10", Level.MEDIUM, roots[-1], f"{roots[-1]}, and no location forbids /.git",
                r"location ~ /\.(?!well-known) { deny all; }",
            )  # fmt: skip


@rule(
    "VC11", "Folders are listed",
    "Whoever opens a folder sees the names of all files in it, also of those no page links to.",
)  # fmt: skip
def autoindex(config: Config) -> Iterator[Finding]:
    for d in all_of(config, "autoindex"):
        if d.args == ["on"] and d.parent and _open(config, d.parent):
            yield Finding("VC11", Level.MEDIUM, d, str(d), "autoindex off;")


@rule(
    "VC12", "Old versions of TLS are accepted",
    "TLS 1.0 and 1.1 were withdrawn in 2021 (RFC 8996), SSL 3 is broken. No browser needs them.",
)  # fmt: skip
def old_tls(config: Config) -> Iterator[Finding]:
    for d in all_of(config, "ssl_protocols"):
        if old := [a for a in d.args if a in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")]:
            worst = Level.HIGH if any(a.startswith("SSL") for a in old) else Level.MEDIUM
            yield Finding(
                "VC12", worst, d, f"accepts {', '.join(old)}", "ssl_protocols TLSv1.2 TLSv1.3;"
            )


@rule(
    "VC13", "The status page is open to everybody",
    "It shows how much traffic the server has, live.",
)  # fmt: skip
def status_page(config: Config) -> Iterator[Finding]:
    for d in all_of(config, "stub_status"):
        if d.parent and _open(config, d.parent):
            yield Finding(
                "VC13", Level.LOW, d, f"{d.parent} has no deny all and no password",
                "allow 127.0.0.1; deny all;",
            )  # fmt: skip


@rule(
    "VC14", "The version of nginx is announced",
    "It stands in every answer and on every error page, and saves an attacker the guessing.",
)  # fmt: skip
def server_tokens(config: Config) -> Iterator[Finding]:
    for http in all_of(config, "http"):
        for server in http.children("server"):
            tokens = server.effective("server_tokens")
            default = not tokens and config.complete(server)
            if default or (tokens and tokens[-1].args == ["on"]):
                yield Finding(
                    "VC14", Level.LOW, tokens[-1] if tokens else http,
                    "server_tokens is on" + ("" if tokens else ", which is the default"),
                    "server_tokens off; in the http block",
                )  # fmt: skip
