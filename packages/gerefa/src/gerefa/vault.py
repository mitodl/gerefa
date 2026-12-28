"""HashiCorp Vault tokens: one browser login, shared through a cache on disk.

Each token is cached at `<address>_<role>.json`, in `$VAULT_TOKEN_CACHE_DIR` or
`~/.cache/vault`. Other tools read those files, so the name and the `token` key
can't change without changing them too.
"""

import contextlib
import fcntl
import json
import os
import secrets
import sys
import tempfile
import time
import webbrowser
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request, urlopen

from gerefa.credentials import Credential, CredentialRequest
from gerefa.errors import GerefaError, NotLoggedInError, UnavailableError

# Vault only accepts a redirect address that its role lists. This is the one
# Vault's own command line uses.
CALLBACK_PORT = 8250
CALLBACK_PATH = "/oidc/callback"
REDIRECT_URI = f"http://localhost:{CALLBACK_PORT}{CALLBACK_PATH}"
LOGIN_TIMEOUT_SECONDS = 180
REQUEST_TIMEOUT_SECONDS = 10
FORBIDDEN = 403


@dataclass(frozen=True)
class VaultToken:
    """A token Vault accepts. Kept out of repr so logs can't leak it."""

    token: str = field(repr=False)
    # None for a token that never expires.
    expires_at: datetime | None


class VaultProvider:
    """Get a Vault token for the environment and role a command asks for.

    The `service` setting names the registry service that has Vault's `url`. The
    role is the OIDC role to log in with.
    """

    def get(self, request: CredentialRequest) -> Credential:
        """Use the cached token, or log in if someone is there to do it."""
        service = str(request.settings.get("service", "vault"))
        endpoint = request.services.get(service)
        if endpoint is None:
            msg = f"there is no {service} in {request.environment}"
            raise UnavailableError(msg)
        address = str(endpoint["url"]).rstrip("/")
        found = cached_token(address, request.role)
        if found is None:
            if not request.interactive:
                msg = (
                    f"not logged in to {address} as {request.role}. Run `login "
                    f"{request.name} --env {request.environment} --role {request.role}`"
                )
                raise NotLoggedInError(msg)
            found = log_in(address, request.role)
        variables = {"VAULT_ADDR": address, "VAULT_TOKEN": found.token}
        return Credential(variables, found.expires_at)


def cache_path(address: str, role: str) -> Path:
    """Return the file that holds the token for one Vault and role."""
    folder = os.environ.get("VAULT_TOKEN_CACHE_DIR")
    if not folder:
        base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
        folder = str(Path(base) / "vault")
    name = f"{address}_{role}".replace("/", "_").replace(":", "_")
    return Path(folder) / f"{name}.json"


def cached_token(address: str, role: str) -> VaultToken | None:
    """Return the cached token if Vault still accepts it."""
    try:
        data = json.loads(cache_path(address, role).read_text("utf-8"))
        token = data["token"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return _look_up(address, token) if isinstance(token, str) and token else None


def log_in(address: str, role: str) -> VaultToken:
    """Log in with a browser and cache the token.

    Only one process at a time can log in to the same Vault and role. The others
    wait, then use its token.
    """
    path = cache_path(address, role)
    with _lock(path.with_suffix(".lock")):
        if found := cached_token(address, role):
            return found
        token = _browser_login(address, role)
        found = _look_up(address, token)
        if found is None:
            msg = f"{address} rejected the token it issued"
            raise GerefaError(msg)
        _write_private(path, json.dumps({"token": token}))
    return found


@contextlib.contextmanager
def _lock(path: Path) -> Iterator[None]:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handle = path.open("w")
    except OSError as error:
        msg = f"can't write to the token cache: {error}"
        raise GerefaError(msg) from error
    with handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def _write_private(path: Path, text: str) -> None:
    """Replace a file in one step. It is never readable by anyone else."""
    # mkstemp creates the file with mode 0600.
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        Path(temporary).replace(path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def _call(
    address: str,
    path: str,
    *,
    token: str | None = None,
    body: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Call Vault's API. An HTTPError is the caller's to explain."""
    headers = {"X-Vault-Request": "true"}
    if token:
        headers["X-Vault-Token"] = token
    data = json.dumps(body).encode() if body is not None else None
    request = Request(f"{address}/v1/{path}", data=data, headers=headers)
    try:
        with urlopen(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
            reply: dict[str, Any] = json.load(response)
            return reply
    except HTTPError:
        raise
    except (URLError, OSError, ValueError) as error:
        msg = f"can't reach Vault at {address}: {error}"
        raise GerefaError(msg) from error


def _refusal(error: HTTPError) -> str:
    """Return what Vault said, without the request, which may hold a code."""
    try:
        errors = json.load(error)["errors"]
        return "; ".join(str(e) for e in errors) or f"HTTP {error.code}"
    except (OSError, ValueError, KeyError, TypeError):
        return f"HTTP {error.code}"


def _look_up(address: str, token: str) -> VaultToken | None:
    """Ask Vault about a token. None means that Vault no longer accepts it."""
    try:
        data = _call(address, "auth/token/lookup-self", token=token)["data"]
    except HTTPError as error:
        if error.code == FORBIDDEN:
            return None
        msg = f"can't check the token for {address}: {_refusal(error)}"
        raise GerefaError(msg) from error
    expires = data.get("expire_time")
    return VaultToken(token, datetime.fromisoformat(expires) if expires else None)


class _CallbackServer(HTTPServer):
    """Wait for the redirect that carries this login's `state`."""

    allow_reuse_address = True

    def __init__(self, state: str) -> None:
        self.state = state
        self.code: str | None = None
        self.refusal: str | None = None
        # Not all interfaces: only this machine's browser should reach it.
        super().__init__(("localhost", CALLBACK_PORT), _CallbackHandler)

    def handle_error(self, request: object, client_address: object) -> None:
        """Ignore a broken connection. The login's own redirect may still come."""


class _CallbackHandler(BaseHTTPRequestHandler):
    server: _CallbackServer
    # A client that connects and sends nothing can't hold up the login.
    timeout = 5

    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        query = {name: values[0] for name, values in parse_qs(parts.query).items()}
        # Anything on this machine, or any web page, can send a request here. One
        # without this login's state is somebody else's, so keep waiting.
        if parts.path != CALLBACK_PATH or not secrets.compare_digest(
            query.get("state", "").encode(), self.server.state.encode()
        ):
            self._reply(400, "This isn't the login that is in progress.")
        elif code := query.get("code"):
            self.server.code = code
            self._reply(200, "You are logged in. You can close this tab.")
        else:
            self.server.refusal = query.get("error_description") or query.get(
                "error", "no code was returned"
            )
            self._reply(400, "The login failed. The terminal says why.")

    def _reply(self, status: int, text: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.end_headers()
        self.wfile.write(text.encode())

    def log_message(self, format: str, *args: object) -> None:
        """Keep the authorization code out of the terminal."""


def _browser_login(address: str, role: str) -> str:
    """Run Vault's OIDC login and return the new token."""
    # Vault ties the login to this value, so a stolen code can't be used alone.
    client_nonce = secrets.token_urlsafe(32)
    try:
        url = _call(
            address,
            "auth/oidc/oidc/auth_url",
            body={
                "role": role,
                "redirect_uri": REDIRECT_URI,
                "client_nonce": client_nonce,
            },
        )["data"]["auth_url"]
        if not url:
            msg = f"{address} has no OIDC role {role!r} that can log in here"
            raise GerefaError(msg)
        query = parse_qs(urlsplit(url).query)
        state, nonce = query["state"][0], query["nonce"][0]
        code = _wait_for_code(url, state)
        reply = _call(
            address,
            "auth/oidc/oidc/callback?"
            + urlencode(
                {
                    "state": state,
                    "nonce": nonce,
                    "code": code,
                    "client_nonce": client_nonce,
                }
            ),
        )
    except HTTPError as error:
        msg = f"{address} refused the login as {role}: {_refusal(error)}"
        raise GerefaError(msg) from None
    token: str = reply["auth"]["client_token"]
    return token


def _wait_for_code(url: str, state: str) -> str:
    try:
        server = _CallbackServer(state)
    except OSError as error:
        msg = f"can't listen on port {CALLBACK_PORT} for the login: {error}"
        raise GerefaError(msg) from error
    with server:
        print(f"Log in with your browser. If it doesn't open:\n{url}", file=sys.stderr)
        webbrowser.open(url)
        deadline = time.monotonic() + LOGIN_TIMEOUT_SECONDS
        while server.code is None and server.refusal is None:
            server.timeout = deadline - time.monotonic()
            if server.timeout <= 0:
                msg = (
                    f"nobody finished the login within {LOGIN_TIMEOUT_SECONDS} seconds"
                )
                raise GerefaError(msg)
            server.handle_request()
    if server.code is None:
        msg = f"the login failed: {server.refusal}"
        raise GerefaError(msg)
    return server.code
