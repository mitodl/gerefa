"""Browser logins that end with a redirect to a port on this machine."""

import errno
import secrets
import socket
import subprocess
import sys
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit
from urllib.request import HTTPRedirectHandler

from gerefa.errors import GerefaError

LOGIN_TIMEOUT_SECONDS = 180
SHUTDOWN_POLL_SECONDS = 0.05
OPEN_BROWSER = "import sys, webbrowser; webbrowser.open(sys.argv[1])"


@dataclass(frozen=True)
class Callback:
    """The redirect address that a login's server has on its list."""

    port: int
    path: str

    @property
    def url(self) -> str:
        """Return the whole address."""
        return f"http://localhost:{self.port}{self.path}"


class NoRedirects(HTTPRedirectHandler):
    """Fail on a redirect, which would send the token to whatever host it names."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        """Turn the redirect into an HTTPError."""


class _Redirect:
    """Where the callback leaves the outcome of the login with this `state`."""

    def __init__(self, state: str) -> None:
        self.state = state
        self.code: str | None = None
        self.refusal: str | None = None
        self.arrived = threading.Event()


class _CallbackServer(ThreadingHTTPServer):
    """Listen on one loopback address.

    Each connection gets a thread, so that a slow client can't hold up the
    login's own redirect.
    """

    def __init__(
        self,
        family: socket.AddressFamily,
        host: str,
        callback: Callback,
        found: _Redirect,
    ):
        self.address_family = family
        self.path = callback.path
        self.found = found
        super().__init__((host, callback.port), _CallbackHandler)

    def handle_error(self, request: object, client_address: object) -> None:
        """Ignore a broken connection. The login's own redirect may still come."""


class _CallbackHandler(BaseHTTPRequestHandler):
    server: _CallbackServer
    timeout = 5

    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        query = {name: values[0] for name, values in parse_qs(parts.query).items()}
        # Anything on this machine, or any web page, can send a request here. One
        # without this login's state is somebody else's, so keep waiting.
        if parts.path != self.server.path or not secrets.compare_digest(
            query.get("state", "").encode(), self.server.found.state.encode()
        ):
            self._reply(400, "This isn't the login that is in progress.")
        elif code := query.get("code"):
            self._reply(200, "Go back to the terminal. You can close this tab.")
            self.server.found.code = code
            self.server.found.arrived.set()
        else:
            self._reply(400, "The login failed. The terminal says why.")
            self.server.found.refusal = query.get("error_description") or query.get(
                "error", "no code was returned"
            )
            self.server.found.arrived.set()

    def _reply(self, status: int, text: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(text.encode())

    def log_message(self, format: str, *args: object) -> None:
        """Keep the authorization code out of the terminal."""


def _listen(callback: Callback, found: _Redirect) -> list[_CallbackServer]:
    """Listen on both loopback addresses, since `localhost` can mean either.

    Listening on only one would let another process take the other and receive
    the redirect.
    """
    servers: list[_CallbackServer] = []
    try:
        servers.append(_CallbackServer(socket.AF_INET, "127.0.0.1", callback, found))
        try:
            servers.append(_CallbackServer(socket.AF_INET6, "::1", callback, found))
        except OSError as error:
            # This machine has no IPv6, so nothing else can listen there either.
            if error.errno not in {errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT}:
                raise
    except OSError as error:
        for server in servers:
            server.server_close()
        msg = f"can't listen on port {callback.port} for the login: {error}"
        raise GerefaError(msg) from error
    return servers


def _open_browser(url: str) -> None:
    """Open a browser that can't touch this command's output.

    Its own output would land in what this command prints for another program, and
    a browser that stays open would keep a pipe from ending.
    """
    shown = sys.stderr if sys.stderr.isatty() else subprocess.DEVNULL
    # A text browser doesn't return until it closes, so don't wait for it.
    subprocess.Popen(
        [sys.executable, "-I", "-c", OPEN_BROWSER, url],
        stdout=shown,
        stderr=shown,
    )


def wait_for_code(url: str, state: str, callback: Callback) -> str:
    """Open a login page, and return the code its redirect brings back."""
    found = _Redirect(state)
    servers = _listen(callback, found)
    for server in servers:
        threading.Thread(
            target=server.serve_forever, args=(SHUTDOWN_POLL_SECONDS,), daemon=True
        ).start()
    try:
        print(f"Log in with your browser. If it doesn't open:\n{url}", file=sys.stderr)
        _open_browser(url)
        if not found.arrived.wait(LOGIN_TIMEOUT_SECONDS):
            msg = f"nobody finished the login within {LOGIN_TIMEOUT_SECONDS} seconds"
            raise GerefaError(msg)
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
    if found.code is None:
        msg = f"the login failed: {found.refusal}"
        raise GerefaError(msg)
    return found.code
