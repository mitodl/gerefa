"""Credential providers.

A provider turns a request into environment variables for the command. Providers
are entry points in the `gerefa.credential_providers` group, so a distribution can
add one without changing the core.
"""

import os
from collections.abc import Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from datetime import datetime
from importlib.metadata import entry_points
from typing import Protocol, runtime_checkable

from gerefa.errors import GerefaError, NotLoggedInError, UnavailableError
from gerefa.registry import Endpoint, Scalar

PROVIDER_GROUP = "gerefa.credential_providers"


@dataclass(frozen=True)
class CredentialRequest:
    """What a command needs."""

    name: str
    # Where the credential comes from, which may not be where the command acts.
    environment: str
    role: str
    # False in a pipeline, where nobody can finish a browser login.
    interactive: bool
    settings: Mapping[str, Scalar] = field(default_factory=dict)
    services: Mapping[str, Endpoint] = field(default_factory=dict)
    # True when someone ran `login`, not when a command needed the credential.
    explicit: bool = False
    # The file that `cluster kubeconfig` writes, for a provider that uses kubectl.
    kubeconfig: str | None = None


@dataclass(frozen=True)
class Credential:
    """Variables to give the command. Kept out of repr so logs can't leak them."""

    variables: Mapping[str, str] = field(repr=False)
    expires_at: datetime | None = None
    # Patterns such as `DB_*_HOST`, for variables of an earlier login that the
    # command must not inherit from the shell.
    clears: tuple[str, ...] = ()


class CredentialProvider(Protocol):
    """Gets one kind of credential."""

    def get(self, request: CredentialRequest) -> Credential:
        """Return the credential, logging in only if `request.interactive`."""
        ...

    def expiry(self, request: CredentialRequest) -> datetime | None:
        """Return when the credential ends, without creating or logging in to one."""
        ...


@runtime_checkable
class WorksBeside(Protocol):
    """A provider with work to do while a command runs, such as holding a tunnel."""

    def beside(
        self, request: CredentialRequest
    ) -> AbstractContextManager[Mapping[str, str]]:
        """Work until the command ends. Gives variables that replace those of `get`.

        This runs in a process of its own, and only before it gives the variables may
        it ask someone to log in.
        """
        ...


def setting(request: CredentialRequest, name: str) -> str:
    """Return a setting the provider can't work without."""
    if name not in request.settings:
        msg = f"credential {request.name!r} has no `{name}` in its settings"
        raise GerefaError(msg)
    return str(request.settings[name])


def url_of(request: CredentialRequest, default_service: str) -> str:
    """Return the address of the service that a request is for."""
    service = str(request.settings.get("service", default_service))
    endpoint = request.services.get(service)
    if endpoint is None:
        msg = f"there is no {service} in {request.environment}"
        raise UnavailableError(msg)
    if "url" not in endpoint:
        msg = f"{service} in {request.environment} has no `url` in the registry"
        raise GerefaError(msg)
    return str(endpoint["url"]).rstrip("/")


class EnvironmentProvider:
    """Take a credential from variables that are already set, e.g. in a pipeline.

    Each setting maps the variable the command reads to the one it is taken from.
    The source name must contain `{environment}` and `{role}`, so that a token for
    one environment or role can't be handed over as another.
    """

    def get(self, request: CredentialRequest) -> Credential:
        """Copy the variables, and fail if any is missing."""
        parts = {
            "{environment}": request.environment.upper().replace("-", "_"),
            "{role}": request.role.upper().replace("-", "_"),
        }
        names: dict[str, str] = {}
        for target, setting in request.settings.items():
            source = str(setting)
            for placeholder, value in parts.items():
                if placeholder not in source:
                    msg = f"credential {request.name!r}: {source!r} must contain {placeholder}"
                    raise GerefaError(msg)
                source = source.replace(placeholder, value)
            names[target] = source
        if missing := sorted(s for s in names.values() if not os.environ.get(s)):
            msg = f"credential {request.name!r} needs these variables: {', '.join(missing)}"
            raise NotLoggedInError(msg)
        return Credential({t: os.environ[s] for t, s in names.items()})

    def expiry(self, request: CredentialRequest) -> datetime | None:
        """Check that the variables are set. Nothing says when they expire."""
        return self.get(request).expires_at


def load_provider(name: str) -> CredentialProvider:
    """Load an installed provider by name."""
    found = list(entry_points(group=PROVIDER_GROUP, name=name))
    if not found:
        msg = f"credential provider {name!r} is not installed"
        raise GerefaError(msg)
    if len(found) > 1:
        msg = f"more than one installed package provides {name!r} credentials"
        raise GerefaError(msg)
    try:
        provider: CredentialProvider = found[0].load()()
    except (ImportError, AttributeError) as error:
        msg = f"credential provider {name!r} can't be loaded: {error}"
        raise GerefaError(msg) from error
    return provider
