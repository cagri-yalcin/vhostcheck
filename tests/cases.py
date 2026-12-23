"""For every rule: a configuration with the hole, the same one repaired, and a way to look."""

from __future__ import annotations

import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass

from tests.real import ask

INJECT = "/%0d%0aSet-Cookie:%20stolen=1"
EVIL = "https://evil.net"


@dataclass
class Case:
    code: str
    name: str
    weak: str
    fixed: str
    hole: Callable[[int], bool]
    http: str = ""  # in the http block, around both
    fixed_http: str | None = None
    listen: str = ""


def cookie(port: int) -> bool:
    return ask(port, INJECT).header("Set-Cookie") is not None


def reads(target: str, text: str) -> Callable[[int], bool]:
    return lambda port: text in ask(port, target).body


def root_folder(port: int) -> bool:
    """Up to nginx 1.31.10 the whole system, since then the folder of nginx."""
    return any(
        text in ask(port, target).body
        for target, text in (("/etc/passwd", "root:"), ("/nginx.conf", "http {"))
    )


def misses(target: str, header: str) -> Callable[[int], bool]:
    return lambda port: ask(port, target).header(header) is None


def believes(origin: str) -> Callable[[int], bool]:
    return lambda port: (
        ask(port, "/", Origin=origin).header("Access-Control-Allow-Origin") == origin
    )


def speaks_tls10(port: int) -> bool:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1
    context.set_ciphers("ALL:@SECLEVEL=0")
    try:
        with (
            socket.create_connection(("127.0.0.1", port), 5) as raw,
            context.wrap_socket(raw) as s,
        ):
            return s.version() == "TLSv1"
    except (ssl.SSLError, ConnectionError):
        return False


_CORS = "add_header Access-Control-Allow-Credentials true; return 200 ok;"
_CERT = (
    "ssl_certificate @DIR/cert.pem; ssl_certificate_key @DIR/key.pem; "
    "ssl_ciphers ALL:@SECLEVEL=0; return 200 ok;"
)

CASES = [
    Case(
        "VC01", "one step out of the folder",
        "location /static { alias @DIR/site/static/; }",
        "location /static/ { alias @DIR/site/static/; }",
        reads("/static../secret.txt", "PASSWORD"),
    ),
    Case(
        "VC02", "return with $uri",
        "return 302 https://example.com$uri;",
        "return 302 https://example.com$request_uri;",
        cookie,
    ),
    Case(
        "VC02", "rewrite with $uri",
        "rewrite ^ https://example.com$uri permanent;",
        "return 301 https://example.com$request_uri;",
        cookie,
    ),
    Case(
        "VC02", "rewrite inside the site that redirects",
        "rewrite ^ /new$uri redirect;",
        "return 302 /new$request_uri;",
        cookie,
    ),
    Case(
        "VC02", "a group that matches line breaks",
        "location ~ ^/([^/]*)$ { return 302 https://example.com/$1; }",
        r"location ~ ^/([^/\r\n]*)$ { return 302 https://example.com/$1; }",
        cookie,
    ),
    Case(
        "VC02", "a named group",
        "location ~ ^/(?<page>[^/]*)$ { return 302 https://example.com/$page; }",
        "location ~ ^/(?<page>.*)$ { return 302 https://example.com/$page; }",
        cookie,
    ),
    Case(
        "VC02", "through set",
        "set $where $uri; return 302 https://example.com$where;",
        "set $where $request_uri; return 302 https://example.com$where;",
        cookie,
    ),
    Case(
        "VC02", "add_header",
        "add_header X-Path $uri always; return 200 ok;",
        "add_header X-Path $request_uri always; return 200 ok;",
        cookie,
    ),
    Case(
        "VC03", "a header more in the location",
        "add_header X-Frame-Options DENY always; "
        "location / { add_header Cache-Control no-store; return 200 ok; }",
        "add_header X-Frame-Options DENY always; "
        "location / { add_header X-Frame-Options DENY always; add_header Cache-Control no-store; "
        "return 200 ok; }",
        misses("/", "X-Frame-Options"),
    ),
    Case(
        "VC03", "headers set for all servers",
        "add_header X-Served-By web1; return 200 ok;",
        "return 200 ok;",
        misses("/", "Content-Security-Policy"),
        http="add_header Content-Security-Policy \"default-src 'self'\" always;",
    ),
    Case(
        "VC04", "the page for 404",
        "root @DIR/site; add_header X-Content-Type-Options nosniff;",
        "root @DIR/site; add_header X-Content-Type-Options nosniff always;",
        misses("/nothing-here", "X-Content-Type-Options"),
    ),
    Case(
        "VC05", "server in the query",
        "location /get { proxy_pass http://$arg_from; }",
        "location /get { proxy_pass http://127.0.0.1:1; }",
        reads("/get?from=127.0.0.1:@INNER", "INNER SECRET"),
    ),
    Case(
        "VC05", "server in the address",
        "location ~ ^/get/([^/]+)/ { proxy_pass http://$1; }",
        "location ~ ^/get/(images|styles)/ { proxy_pass http://127.0.0.1:@INNER; }",
        reads("/get/127.0.0.1:@INNER/", "INNER SECRET"),
    ),
    Case(
        "VC05", "through set, chosen by a map",
        "set $to $http_x_backend; location / { proxy_pass http://$to; }",
        "location / { if ($to = '') { return 403; } proxy_pass http://$to; }",
        lambda port: "INNER" in ask(port, "/", **{"X-Backend": "127.0.0.1:@INNER"}).body,
        fixed_http="map $http_x_backend $to { default ''; blue 127.0.0.1:1; }",
    ),
    Case(
        "VC06", "every origin",
        f"add_header Access-Control-Allow-Origin $http_origin; {_CORS}",
        f"add_header Access-Control-Allow-Origin $site; {_CORS}",
        believes(EVIL),
        fixed_http=r"map $http_origin $site { ~^https://(www\.)?example\.com$ $http_origin; }",
    ),
    Case(
        "VC06", "a pattern without an end",
        r"location / { if ($http_origin ~ ^https://example\.com) { "
        f"add_header Access-Control-Allow-Origin $http_origin; {_CORS} }} }}",
        r"location / { if ($http_origin ~ ^https://example\.com$) { "
        f"add_header Access-Control-Allow-Origin $http_origin; {_CORS} }} }}",
        believes("https://example.com.evil.net"),
    ),
    Case(
        "VC06", "a map without a beginning",
        f"add_header Access-Control-Allow-Origin $site; {_CORS}",
        f"add_header Access-Control-Allow-Origin $site; {_CORS}",
        believes("https://evil-example.com"),
        http=r"map $http_origin $site { ~example\.com$ $http_origin; }",
        fixed_http=r"map $http_origin $site { ~^https://example\.com$ $http_origin; }",
    ),
    Case(
        "VC07", "allow alone",
        "location / { allow 10.0.0.1; root @DIR/site; }",
        "location / { allow 10.0.0.1; deny all; root @DIR/site; }",
        reads("/page.txt", "WELCOME"),
    ),
    Case(
        "VC08", "a pattern for text files",
        r"root @DIR/site; location /admin { deny all; } location ~ \.txt$ { expires 1d; }",
        r"root @DIR/site; location ^~ /admin { deny all; } location ~ \.txt$ { expires 1d; }",
        reads("/admin/users.txt", "ADMIN ONLY"),
    ),
    Case(
        "VC09", "root is /",
        "root /;",
        "root @DIR/site;",
        root_folder,
    ),
    Case(
        "VC09",
        "root is /etc",
        "root /etc;",
        "root @DIR/site;",
        reads("/passwd", "root:"),
    ),
    Case(
        "VC10", "a forgotten .git",
        "root @DIR/site;",
        r"root @DIR/site; location ~ /\.(?!well-known) { deny all; }",
        reads("/.git/config", "[remote"),
    ),
    Case(
        "VC11", "autoindex",
        "root @DIR/site; autoindex on;",
        "root @DIR/site; autoindex off;",
        reads("/static/", "logo.svg"),
    ),
    Case(
        "VC12", "TLS 1.0",
        f"ssl_protocols TLSv1 TLSv1.1 TLSv1.2; {_CERT}",
        f"ssl_protocols TLSv1.2 TLSv1.3; {_CERT}",
        speaks_tls10,
        listen=" ssl",
    ),
    Case(
        "VC13", "stub_status",
        "location /status { stub_status; }",
        "location /status { stub_status; allow 10.0.0.1; deny all; }",
        reads("/status", "Active connections"),
    ),
    Case(
        "VC14", "the Server header",
        "return 200 ok;",
        "server_tokens off; return 200 ok;",
        lambda port: "/" in (ask(port, "/").header("Server") or ""),
    ),
]  # fmt: skip
