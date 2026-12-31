"""HashiCorp Vault tokens: one browser login, shared through a cache on disk.

Each token is cached at `<address>_<role>.json`, in `$VAULT_TOKEN_CACHE_DIR`,
`$XDG_CACHE_HOME/vault` or `~/.cache/vault`. Other tools read those files, so the name and the `token` key
can't change without changing them too.

A pipeline has no browser. It sets `VAULT_AWS_AUTH_ROLE`, and logs in with the AWS
credentials it already has. Those tokens are never written to disk.
"""

import base64
import fcntl
import json
import os
import re
import secrets
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request, build_opener

from pydantic import AwareDatetime, BaseModel, Field, ValidationError

from gerefa.browser import Callback, NoRedirects, wait_for_code
from gerefa.cache import cache_folder, lock, write_private
from gerefa.credentials import Credential, CredentialRequest, url_of
from gerefa.errors import GerefaError, NotLoggedInError

# Vault only accepts a redirect address that its role lists. This is the one
# Vault's own command line uses.
CALLBACK_PORT = 8250
CALLBACK_PATH = "/oidc/callback"
REQUEST_TIMEOUT_SECONDS = 10
FORBIDDEN = 403
# The role to log in as with AWS credentials, and where Vault has that login.
AWS_ROLE_VARIABLE = "VAULT_AWS_AUTH_ROLE"
AWS_LOGIN_PATH = "auth/aws/login"
STS_URL = "https://sts.amazonaws.com/"
STS_BODY = "Action=GetCallerIdentity&Version=2011-06-15"
# Printable, with no spaces: anything else can't go in a request header.
TOKEN_PATTERN = r"^[!-~]+$"


class _AuthUrl(BaseModel):
    auth_url: str


class _AuthUrlReply(BaseModel):
    data: _AuthUrl


class _Auth(BaseModel):
    client_token: str = Field(pattern=TOKEN_PATTERN)


class _LoginReply(BaseModel):
    auth: _Auth


class _TokenInfo(BaseModel):
    # Required, though it is null for a token that never expires.
    expire_time: AwareDatetime | None


class _LookupReply(BaseModel):
    data: _TokenInfo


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
        address = address_of(request)
        found = get_token(address, request)
        if request.explicit and not aws_role():
            _save_for_vault_cli(address, found.token)
        variables = {"VAULT_ADDR": address, "VAULT_TOKEN": found.token}
        return Credential(variables, found.expires_at)

    def expiry(self, request: CredentialRequest) -> datetime | None:
        """Return when the cached token expires."""
        return valid_token(address_of(request), request).expires_at


def address_of(request: CredentialRequest) -> str:
    """Return the address of the Vault that a request is for."""
    return url_of(request, "vault")


def aws_role() -> str | None:
    """Return the role to log in as with AWS credentials, if this is a pipeline."""
    return os.environ.get(AWS_ROLE_VARIABLE)


def valid_token(address: str, request: CredentialRequest) -> VaultToken:
    """Return the cached token, or say how to log in."""
    if role := aws_role():
        # Commands won't use the cached token, so its expiry would mislead.
        msg = f"each command logs in to {address} with AWS as {role}"
        raise NotLoggedInError(msg)
    if found := cached_token(address, request.role):
        return found
    msg = f"not logged in to {address} as {request.role}"
    login = f"login {request.name} --env {request.environment} --role {request.role}"
    raise NotLoggedInError(msg, login)


def get_token(address: str, request: CredentialRequest) -> VaultToken:
    """Return the cached token, or log in if someone is there to do it."""
    if role := aws_role():
        return _aws_login(address, role)
    try:
        return valid_token(address, request)
    except NotLoggedInError:
        if not request.interactive:
            raise
    return log_in(address, request.role)


def _save_for_vault_cli(address: str, token: str) -> None:
    """Leave the token where the `vault` command looks for it, as its own login does.

    It has room for one token, so only an explicit login may replace it.
    """
    try:
        write_private(Path.home() / ".vault-token", token)
    except OSError as error:
        msg = f"logged in, but can't save the token for the vault command: {error}"
        raise GerefaError(msg) from error
    print(f"To use the vault command: export VAULT_ADDR={address}", file=sys.stderr)


def _aws_login(address: str, role: str) -> VaultToken:
    """Log in with this process's AWS credentials.

    Vault sends the signed request to AWS to learn who made it.
    """
    try:
        from botocore.auth import SigV4Auth
        from botocore.awsrequest import AWSRequest
        from botocore.exceptions import BotoCoreError, ClientError
        from botocore.session import Session
    except ImportError as error:
        msg = f"{AWS_ROLE_VARIABLE} is set, which needs `gerefa[aws]` installed"
        raise GerefaError(msg) from error
    try:
        credentials = Session().get_credentials()
        if credentials is None:
            msg = f"{AWS_ROLE_VARIABLE} is set, but there are no AWS credentials here"
            raise NotLoggedInError(msg)
        signed = AWSRequest(
            "POST",
            STS_URL,
            headers={
                "Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
                "Host": urlsplit(STS_URL).netloc,
            },
            data=STS_BODY,
        )
        SigV4Auth(credentials, "sts", "us-east-1").add_auth(signed)
    except (BotoCoreError, ClientError) as error:
        msg = f"can't get AWS credentials for the Vault login: {error}"
        raise GerefaError(msg) from error
    headers = json.dumps(dict(signed.headers.items()))
    body = {
        "role": role,
        "iam_http_request_method": "POST",
        "iam_request_url": base64.b64encode(STS_URL.encode()).decode(),
        "iam_request_body": base64.b64encode(STS_BODY.encode()).decode(),
        "iam_request_headers": base64.b64encode(headers.encode()).decode(),
    }
    try:
        reply = call(_LoginReply, address, AWS_LOGIN_PATH, body=body)
    except HTTPError as error:
        msg = f"{address} refused the AWS login as {role}: {refusal(error)}"
        raise GerefaError(msg) from None
    found = _look_up(address, reply.auth.client_token)
    if found is None:
        msg = f"{address} rejected the token it issued"
        raise GerefaError(msg)
    print(f"Logged in to {address} with AWS as {role}", file=sys.stderr)
    return found


def cache_path(address: str, role: str) -> Path:
    """Return the file that holds the token for one Vault and role."""
    folder = os.environ.get("VAULT_TOKEN_CACHE_DIR") or str(cache_folder("vault"))
    name = f"{address}_{role}".replace("/", "_").replace(":", "_")
    return Path(folder) / f"{name}.json"


def cached_token(address: str, role: str) -> VaultToken | None:
    """Return the cached token if Vault still accepts it."""
    path = cache_path(address, role)
    try:
        text = path.read_text("utf-8")
        token = json.loads(text)["token"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    # A token someone saved by hand may end in a newline.
    token = token.strip() if isinstance(token, str) else ""
    if not re.fullmatch(TOKEN_PATTERN, token):
        return None
    found = _look_up(address, token)
    if found is None:
        _forget(path, text)
    return found


def _forget(path: Path, text: str) -> None:
    """Delete a token Vault rejected, unless a login has replaced it.

    Otherwise a program that keeps retrying, such as k9s, would ask Vault about it
    each time.
    """
    try:
        with path.with_suffix(".lock").open("w") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if path.read_text("utf-8") == text:
                path.unlink()
    except OSError:
        # A login is in progress, or the folder is read-only.
        return


def log_in(address: str, role: str) -> VaultToken:
    """Log in with a browser and cache the token.

    Only one process at a time can log in to the same Vault and role. The others
    wait, then use its token.
    """
    path = cache_path(address, role)
    # Two, because the one ahead may itself be waiting for the browser.
    with lock(path.with_suffix(".lock"), turns=2):
        if found := cached_token(address, role):
            return found
        # Every login uses the same port, whichever Vault it is for.
        with lock(cache_folder("gerefa") / "browser-login.lock"):
            token = _browser_login(address, role)
        found = _look_up(address, token)
        if found is None:
            msg = f"{address} rejected the token it issued"
            raise GerefaError(msg)
        write_private(path, json.dumps({"token": token}))
    return found


def call[Reply: BaseModel](
    model: type[Reply],
    address: str,
    path: str,
    *,
    token: str | None = None,
    body: Mapping[str, str] | None = None,
) -> Reply:
    """Call Vault's API. An HTTPError is the caller's to explain."""
    headers = {"X-Vault-Request": "true"}
    if token:
        headers["X-Vault-Token"] = token
    data = json.dumps(body).encode() if body is not None else None
    request = Request(f"{address}/v1/{path}", data=data, headers=headers)
    try:
        with build_opener(NoRedirects).open(
            request, timeout=REQUEST_TIMEOUT_SECONDS
        ) as response:
            text = response.read()
    except HTTPError:
        raise
    except (OSError, HTTPException) as error:
        msg = f"can't reach Vault at {address}: {error}"
        raise GerefaError(msg) from error
    try:
        return model.model_validate_json(text)
    except ValidationError:
        # The error would quote the reply, which can hold a token.
        msg = f"{address} sent a reply that isn't Vault's"
        raise GerefaError(msg) from None


def refusal(error: HTTPError) -> str:
    """Return what Vault said, without the request, which may hold a code."""
    try:
        errors = json.load(error)["errors"]
        return "; ".join(str(e) for e in errors) or f"HTTP {error.code}"
    except (OSError, HTTPException, ValueError, KeyError, TypeError):
        return f"HTTP {error.code}"


def _look_up(address: str, token: str) -> VaultToken | None:
    """Ask Vault about a token. None means that Vault no longer accepts it."""
    try:
        reply = call(_LookupReply, address, "auth/token/lookup-self", token=token)
    except HTTPError as error:
        if error.code == FORBIDDEN:
            return None
        msg = f"can't check the token for {address}: {refusal(error)}"
        raise GerefaError(msg) from error
    return VaultToken(token, reply.data.expire_time)


def _browser_login(address: str, role: str) -> str:
    """Run Vault's OIDC login and return the new token."""
    # Vault ties the login to this value, so a stolen code can't be used alone.
    client_nonce = secrets.token_urlsafe(32)
    callback = Callback(CALLBACK_PORT, CALLBACK_PATH)
    try:
        url = call(
            _AuthUrlReply,
            address,
            "auth/oidc/oidc/auth_url",
            body={
                "role": role,
                "redirect_uri": callback.url,
                "client_nonce": client_nonce,
            },
        ).data.auth_url
        if not url:
            msg = f"{address} has no OIDC role {role!r} that can log in here"
            raise GerefaError(msg)
        query = parse_qs(urlsplit(url).query)
        if "state" not in query or "nonce" not in query:
            msg = f"{address} sent a login address without a state and nonce"
            raise GerefaError(msg)
        state, nonce = query["state"][0], query["nonce"][0]
        code = wait_for_code(url, state, callback)
        reply = call(
            _LoginReply,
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
        msg = f"{address} refused the login as {role}: {refusal(error)}"
        raise GerefaError(msg) from None
    return reply.auth.client_token
