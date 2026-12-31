"""Log in to StarRocks as yourself, through Keycloak.

`bin/starrocks-auth` in ol-data-platform reads and writes the same files in
`~/.cache/starrocks-auth`, so one login serves both. Their names and keys can't
change here alone.
"""

import re
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from gerefa import oidc
from gerefa.browser import Callback
from gerefa.cache import cache_folder, lock, write_private
from gerefa.credentials import Credential, CredentialRequest, setting
from gerefa.errors import GerefaError, NotLoggedInError, UnavailableError

# StarRocks checks the token each time dbt connects, which it does for every model.
MINIMUM_SECONDS = 10 * 60
# Treat a token as expired a little early, as bin/starrocks-auth does.
EXPIRY_BUFFER_SECONDS = 30
# What `eval "$(starrocks-auth --output env)"` may have left in the shell. A QA
# command must not find production's login there.
CLEARS = (
    "STARROCKS_*_HOST",
    "STARROCKS_*ID_TOKEN_FILE",
    "STARROCKS_TOKEN",
    "STARROCKS_PASSWORD",
)
# How much of the user id tells apart two addresses that end up spelled alike.
DEV_NAME_ID_LENGTH = 8


class _Session(BaseModel):
    """The cache file, as bin/starrocks-auth writes it."""

    username: str
    access_token: str = Field(repr=False)
    expires_at: float
    id_token: str = Field(repr=False)
    refresh_token: str | None = Field(default=None, repr=False)
    refresh_expires_at: float = 0

    def seconds_left(self) -> float:
        """Return how long StarRocks will accept the ID token."""
        return float(oidc.claims(self.id_token)["exp"]) - time.time()

    def named(self) -> bool:
        """Check for a StarRocks user. Keycloak didn't always send one."""
        return "starrocks_username" in oidc.claims(self.access_token)

    def usable_for(self, seconds: float) -> bool:
        return self.named() and self.seconds_left() >= seconds

    def refreshable(self) -> bool:
        return bool(self.refresh_token) and self.refresh_expires_at > time.time()

    def ends_at(self) -> datetime:
        """Return when the next command would need a browser."""
        last = max(self.seconds_left() + time.time(), self.refresh_expires_at)
        return datetime.fromtimestamp(last, UTC)


class StarRocksProvider:
    """Get an ID token for StarRocks, in a file that MySQL clients can read."""

    def get(self, request: CredentialRequest) -> Credential:
        """Use the cached login, refresh it, or log in if someone is there."""
        client, host, port = _connection(request)
        environment = request.environment
        # Two, because the one ahead may itself be waiting for the browser.
        with lock(_folder() / f"{environment}.lock", turns=2):
            session = _current(request, client)
            token_file = _folder() / f"{environment}.id_token"
            write_private(token_file, session.id_token)
        found = oidc.claims(session.access_token)
        part = environment.upper()
        variables = {
            "STARROCKS_USER": str(found["starrocks_username"]),
            "STARROCKS_DEV_NAME": dev_name(found),
            "STARROCKS_HOST": host,
            "STARROCKS_PORT": port,
            "STARROCKS_ID_TOKEN_FILE": str(token_file),
            # A dbt target reads only its own environment's, so a production login
            # can't reach QA's.
            f"STARROCKS_{part}_HOST": host,
            f"STARROCKS_{part}_ID_TOKEN_FILE": str(token_file),
        }
        return Credential(variables, session.ends_at(), CLEARS)

    def expiry(self, request: CredentialRequest) -> datetime | None:
        """Return when the cached login ends, without asking Keycloak."""
        _connection(request)
        session = _load(request.environment)
        if (
            session
            and session.named()
            and (session.usable_for(0) or session.refreshable())
        ):
            return session.ends_at()
        raise _not_logged_in(request)


def dev_name(claims: dict[str, Any]) -> str:
    """Return what ol-dbt calls this person's own copies of a lake.

    A plain `@mit.edu` address gives the part before the `@`. Any other is spelled
    out, with the start of the user id, so that two people never share a name: one's
    cleanup would drop the other's tables. bin/starrocks-auth has the same rule.
    """
    username = str(claims.get("preferred_username", "")).lower()
    local, _, domain = username.partition("@")
    if domain == "mit.edu" and re.fullmatch(r"[a-z0-9_]+", local):
        return local
    name = re.sub(r"[^a-z0-9]+", "_", username).strip("_")
    if len(name) < 2:
        msg = f"can't name your copies of a lake after the username {username!r}"
        raise GerefaError(msg)
    user_id = re.sub(r"[^a-z0-9]", "", str(claims["sub"]).lower())
    return f"{name}_{user_id[:DEV_NAME_ID_LENGTH]}"


def _folder() -> Path:
    return cache_folder("starrocks-auth")


def _connection(request: CredentialRequest) -> tuple[oidc.Client, str, str]:
    """Return how to log in, and StarRocks' host and port."""
    service = request.services.get("starrocks", {})
    if "issuer" not in service:
        msg = f"StarRocks in {request.environment} has no login with your own account"
        raise UnavailableError(msg)
    client = oidc.Client(
        issuer=str(service["issuer"]),
        client_id=setting(request, "client_id"),
        callback=Callback(int(setting(request, "callback_port")), "/callback"),
    )
    return client, str(service["host"]), str(service["port"])


def _not_logged_in(request: CredentialRequest) -> NotLoggedInError:
    msg = f"not logged in to StarRocks in {request.environment}"
    return NotLoggedInError(msg, f"login {request.name} --env {request.environment}")


def _current(request: CredentialRequest, client: oidc.Client) -> _Session:
    """Return a login with time left on it."""
    session = _load(request.environment)
    if session and session.usable_for(MINIMUM_SECONDS):
        return session
    if session and session.refresh_token and session.refreshable():
        try:
            tokens = oidc.refresh(client, session.refresh_token)
        except GerefaError as error:
            if not session.usable_for(EXPIRY_BUFFER_SECONDS):
                raise
            minutes = int(session.seconds_left() // 60)
            print(
                f"Couldn't renew the StarRocks login, which has {minutes} minutes "
                f"left: {error}",
                file=sys.stderr,
            )
            return session
        if tokens:
            session = _save(request.environment, tokens)
            if session.usable_for(MINIMUM_SECONDS):
                return session
    if not request.interactive:
        # Near the end of a session, a refresh can't add much time.
        if session and session.usable_for(EXPIRY_BUFFER_SECONDS):
            return session
        raise _not_logged_in(request)
    session = _save(request.environment, oidc.log_in(client))
    if not session.named():
        msg = f"{client.issuer} logged you in, but gave you no StarRocks username"
        raise GerefaError(msg)
    if not session.usable_for(EXPIRY_BUFFER_SECONDS):
        msg = (
            "the new StarRocks login has already ended. Is this machine's clock right?"
        )
        raise GerefaError(msg)
    return session


def _load(environment: str) -> _Session | None:
    try:
        text = (_folder() / f"{environment}.json").read_text("utf-8")
        session = _Session.model_validate_json(text)
        # A token that can't be read is no use, and would fail later.
        session.named()
        session.seconds_left()
    except (OSError, ValueError, TypeError, KeyError, GerefaError):
        return None
    return session


def _save(environment: str, tokens: oidc.Tokens) -> _Session:
    now = time.time()
    found = oidc.claims(tokens.access_token)
    session = _Session(
        username=str(found.get("starrocks_username", "")),
        access_token=tokens.access_token,
        expires_at=now + tokens.expires_in - EXPIRY_BUFFER_SECONDS,
        id_token=tokens.id_token,
        refresh_token=tokens.refresh_token,
        refresh_expires_at=now + tokens.refresh_expires_in - EXPIRY_BUFFER_SECONDS,
    )
    write_private(_folder() / f"{environment}.json", session.model_dump_json())
    return session
