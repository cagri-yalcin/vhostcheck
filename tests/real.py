"""Runs a real nginx with a configuration, for as long as a test needs it."""

from __future__ import annotations

import http.server
import os
import shutil
import socket
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

NGINX = shutil.which("nginx") or "/usr/sbin/nginx"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def configuration(folder: Path, port: int, body: str, *, http: str = "", listen: str = "") -> Path:
    """``@DIR`` in the body is the folder, ``@INNER`` a server that only nginx should reach."""
    user = "user root;\n" if hasattr(os, "geteuid") and os.geteuid() == 0 else ""
    temp = "\n".join(
        f"  {n}_temp_path {folder}/tmp-{n};"
        for n in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi")
    )
    text = f"""{user}pid {folder}/nginx.pid;
error_log {folder}/error.log;
events {{ }}
http {{
  access_log off;
{temp}
  {http}
  server {{
    listen 127.0.0.1:{port}{listen};
    {body}
  }}
}}
"""
    path = folder / "nginx.conf"
    path.write_text(text.replace("@DIR", str(folder)), encoding="utf-8")
    return path


@dataclass
class Answer:
    status: int
    head: str
    body: str

    def header(self, name: str) -> str | None:
        for line in self.head.split("\r\n")[1:]:
            key, _, value = line.partition(":")
            if key.lower() == name.lower():
                return value.strip()
        return None


def ask(port: int, target: str, **headers: str) -> Answer:
    """The target goes out exactly as written; a library would tidy it."""
    lines = [f"GET {target} HTTP/1.1", "Connection: close"]
    lines += [f"{k}: {v}" for k, v in ({"Host": "localhost"} | headers).items()]
    with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
        s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    head, _, body = data.decode("utf-8", "replace").partition("\r\n\r\n")
    return Answer(int(head.split()[1]), head, body)


@contextmanager
def nginx(path: Path, port: int) -> Iterator[None]:
    process = subprocess.Popen(
        [NGINX, "-c", str(path), "-e", str(path.parent / "error.log"), "-g", "daemon off;"],
        stderr=subprocess.PIPE,
    )
    try:
        for _ in range(100):
            if process.poll() is not None:
                assert process.stderr
                raise AssertionError(process.stderr.read().decode())
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.05)
        yield
    finally:
        process.terminate()
        process.wait(10)


@contextmanager
def inner_server() -> Iterator[tuple[int, list[str]]]:
    """A machine behind nginx. Keeps the headers of every request it gets."""
    seen: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen.append(str(self.headers))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"INNER SECRET")

        def log_message(self, *_: object) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1], seen
    finally:
        server.shutdown()
        server.server_close()
