"""AWS credentials that Vault issues, cached until shortly before they expire."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.error import HTTPError

from pydantic import AwareDatetime, BaseModel, ValidationError

from gerefa import vault
from gerefa.cache import cache_folder, lock, write_private
from gerefa.credentials import Credential, CredentialRequest, setting
from gerefa.errors import GerefaError, NotLoggedInError

# Replace credentials this long before they expire, so that a command which has
# just received them has time to finish.
EXPIRY_MARGIN = timedelta(minutes=5)


class _Keys(BaseModel):
    access_key: str
    secret_key: str
    security_token: str


class _Lease(BaseModel):
    data: _Keys
    lease_duration: int


class _Cached(_Keys):
    expires_at: AwareDatetime


class VaultAwsProvider:
    """Get AWS credentials from one of Vault's AWS secrets engines.

    The `mount` setting is the engine's path, and `aws_role` is the name of its
    role, in which `{role}` stands for the role asked for. The Vault login uses the
    OIDC role of the same name. `service` is as for the `vault` provider.
    """

    def get(self, request: CredentialRequest) -> Credential:
        """Use the cached credentials, or ask Vault for new ones."""
        address = vault.address_of(request)
        if vault.aws_role():
            # A pipeline's worker keeps its disk, and another job may be next.
            token = vault.get_token(address, request)
            return _credential(_issue(address, token.token, request))
        path = _path(address, request)
        if found := _cached(path):
            return _credential(found)
        # Outside the lock, so that a program nobody can log in from fails now
        # instead of waiting for a login somewhere else.
        token = vault.get_token(address, request)
        with lock(path.with_suffix(".lock")):
            if found := _cached(path):
                return _credential(found)
            found = _issue(address, token.token, request)
            write_private(path, found.model_dump_json())
        return _credential(found)

    def expiry(self, request: CredentialRequest) -> datetime | None:
        """Return when these credentials end, without asking Vault for any.

        A Vault login is enough to get them, so its expiry counts too.
        """
        address = vault.address_of(request)
        cached = None if vault.aws_role() else _cached(_path(address, request))
        try:
            login = vault.valid_token(address, request)
        except NotLoggedInError:
            if cached is None:
                raise
            return cached.expires_at
        if login.expires_at is None or cached is None:
            return login.expires_at
        return max(login.expires_at, cached.expires_at)


def _aws_role(request: CredentialRequest) -> str:
    return setting(request, "aws_role").replace("{role}", request.role)


def _path(address: str, request: CredentialRequest) -> Path:
    # Not in Vault's cache folder, which some containers can read.
    parts = [address, setting(request, "mount"), _aws_role(request)]
    name = "_".join(parts).replace("/", "_").replace(":", "_")
    return cache_folder("gerefa") / "aws" / f"{name}.json"


def _cached(path: Path) -> _Cached | None:
    try:
        found = _Cached.model_validate_json(path.read_bytes())
    except (OSError, ValidationError):
        return None
    return found if found.expires_at > datetime.now(UTC) + EXPIRY_MARGIN else None


def _issue(address: str, token: str, request: CredentialRequest) -> _Cached:
    role = _aws_role(request)
    asked_at = datetime.now(UTC)
    try:
        lease = vault.call(
            _Lease, address, f"{setting(request, 'mount')}/creds/{role}", token=token
        )
    except HTTPError as error:
        msg = (
            f"{address} won't issue AWS credentials for {role}: {vault.refusal(error)}"
        )
        raise GerefaError(msg) from None
    expires_at = asked_at + timedelta(seconds=lease.lease_duration)
    return _Cached(**lease.data.model_dump(), expires_at=expires_at)


def _credential(found: _Cached) -> Credential:
    variables = {
        "AWS_ACCESS_KEY_ID": found.access_key,
        "AWS_SECRET_ACCESS_KEY": found.secret_key,
        "AWS_SESSION_TOKEN": found.security_token,
        # The old name. `aws` prefers it, so one left in the environment would win.
        "AWS_SECURITY_TOKEN": found.security_token,
    }
    return Credential(variables, found.expires_at)
