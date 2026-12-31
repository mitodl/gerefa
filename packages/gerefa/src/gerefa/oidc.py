"""Log in to Keycloak as a person, with a browser and PKCE.

For public clients, which have no secret: the code from the browser is only worth
something to the process that started the login.
"""

import base64
import hashlib
import json
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from http.client import HTTPException
from typing import Any
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import Request, build_opener

from pydantic import BaseModel, Field, ValidationError

from gerefa.browser import Callback, NoRedirects, wait_for_code
from gerefa.cache import cache_folder, lock
from gerefa.errors import GerefaError

REQUEST_TIMEOUT_SECONDS = 30


@dataclass(frozen=True)
class Client:
    """A public client, and the redirect address its server allows."""

    issuer: str
    client_id: str
    callback: Callback
    scope: str = "openid profile email"


class Tokens(BaseModel):
    """What the server sends after a login. Kept out of repr so logs can't leak it."""

    access_token: str = Field(repr=False)
    id_token: str = Field(repr=False)
    refresh_token: str | None = Field(default=None, repr=False)
    expires_in: int
    # Keycloak's own field. Without it, nothing says when the session ends.
    refresh_expires_in: int = 0


class RefusedError(GerefaError):
    """The server answered, and said no."""


def log_in(client: Client) -> Tokens:
    """Log in with a browser."""
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode()).digest()
    state = secrets.token_urlsafe(32)
    query = {
        "response_type": "code",
        "client_id": client.client_id,
        "redirect_uri": client.callback.url,
        "scope": client.scope,
        "state": state,
        "code_challenge": base64.urlsafe_b64encode(digest).rstrip(b"=").decode(),
        "code_challenge_method": "S256",
    }
    url = f"{client.issuer}/protocol/openid-connect/auth?{urlencode(query)}"
    # Every login that uses this port waits for the others.
    with lock(cache_folder("gerefa") / f"browser-login-{client.callback.port}.lock"):
        code = wait_for_code(url, state, client.callback)
    return _request_tokens(
        client,
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": client.callback.url,
            "code_verifier": verifier,
        },
    )


def refresh(client: Client, refresh_token: str) -> Tokens | None:
    """Get new tokens without a browser. None means that the session is over."""
    try:
        return _request_tokens(
            client, {"grant_type": "refresh_token", "refresh_token": refresh_token}
        )
    except RefusedError:
        return None


def claims(token: str) -> dict[str, Any]:
    """Read a token's claims. This doesn't check who signed it.

    That is safe only for a token that came straight from the server.
    """
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        found = json.loads(base64.urlsafe_b64decode(payload))
    except (IndexError, ValueError):
        found = None
    if not isinstance(found, dict):
        msg = "the login server sent a token that can't be read"
        raise GerefaError(msg)
    return found


def _request_tokens(client: Client, form: Mapping[str, str]) -> Tokens:
    body = urlencode({**form, "client_id": client.client_id}).encode()
    request = Request(f"{client.issuer}/protocol/openid-connect/token", data=body)
    try:
        with build_opener(NoRedirects).open(
            request, timeout=REQUEST_TIMEOUT_SECONDS
        ) as response:
            text = response.read()
    except HTTPError as error:
        if error.code in {400, 401}:
            msg = f"{client.issuer} refused the login: {_reason(error)}"
            raise RefusedError(msg) from None
        # Such as a 502, which says nothing about the session.
        msg = f"{client.issuer} isn't working: HTTP {error.code}"
        raise GerefaError(msg) from None
    except (OSError, HTTPException) as error:
        msg = f"can't reach {client.issuer}: {error}"
        raise GerefaError(msg) from error
    try:
        return Tokens.model_validate_json(text)
    except ValidationError:
        # The error would quote the reply, which can hold a token.
        msg = f"{client.issuer} sent a reply without the tokens for a login"
        raise GerefaError(msg) from None


def _reason(error: HTTPError) -> str:
    try:
        reply = json.load(error)
        return str(reply.get("error_description") or reply["error"])
    except (OSError, HTTPException, ValueError, KeyError, AttributeError):
        return f"HTTP {error.code}"
