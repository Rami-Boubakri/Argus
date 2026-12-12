"""Serve a generated HTML report over local HTTP (ARG-70).

Opening ``report.html`` as a file depends on the program associated with ``.html`` on the
machine (a text editor on some Windows setups). Serving it on the loopback address and
opening the ``http://`` URL always uses the default web browser instead.
"""

from __future__ import annotations

import contextlib
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import quote

LOCAL_HOST = "127.0.0.1"
REPORT_PORT = 8060


def make_report_server(report: Path, port: int = REPORT_PORT) -> ThreadingHTTPServer:
    """Bind a loopback HTTP server on the folder of ``report``. Port 0 picks a free port."""
    handler = partial(SimpleHTTPRequestHandler, directory=str(report.resolve().parent))
    return ThreadingHTTPServer((LOCAL_HOST, port), handler)


def report_url(server: ThreadingHTTPServer, report: Path) -> str:
    """The URL of ``report`` on ``server``."""
    port = server.server_address[1]
    return f"http://{LOCAL_HOST}:{port}/{quote(report.name)}"


def serve_until_interrupted(server: ThreadingHTTPServer) -> None:
    """Serve until Ctrl+C, then release the port."""
    try:
        with contextlib.suppress(KeyboardInterrupt):
            server.serve_forever()
    finally:
        server.server_close()
