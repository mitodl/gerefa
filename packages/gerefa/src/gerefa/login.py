"""`login` and `status`: get credentials ahead of time, and see which are valid."""

import json
import sys
from collections.abc import Iterator
from datetime import datetime
from functools import partial
from typing import Annotated, Literal

from cyclopts import App, Parameter
from pydantic import BaseModel

from gerefa.credentials import CredentialRequest, load_provider
from gerefa.errors import GerefaError, NotLoggedInError, UnavailableError, UsageError
from gerefa.registry import TARGET_ENVIRONMENT, Registry


class CredentialStatus(BaseModel):
    """Whether one credential can be used now."""

    credential: str
    environment: str
    role: str
    state: Literal["valid", "not_logged_in", "error"]
    expires_at: datetime | None = None
    message: str | None = None


def _request(
    registry: Registry, name: str, environment: str, role: str, interactive: bool
) -> CredentialRequest:
    return CredentialRequest(
        name=name,
        environment=environment,
        role=role,
        interactive=interactive,
        settings=registry.credentials[name].settings,
        services=registry.endpoints(environment) | registry.shared(),
    )


def _one_of(what: str, value: str | None, allowed: list[str]) -> str:
    choices = ", ".join(allowed)
    if value is None:
        msg = f"{what} is required: {choices}"
        raise UsageError(msg)
    if value not in allowed:
        msg = f"{what} can't be {value!r}. Choose from: {choices}"
        raise UsageError(msg)
    return value


def _sources(registry: Registry, name: str) -> list[str]:
    """Return the environments a credential can come from."""
    source = registry.credentials[name].environment
    return list(registry.environments) if source == TARGET_ENVIRONMENT else [source]


def statuses(registry: Registry) -> Iterator[CredentialStatus]:
    """Check every credential, without logging in to anything."""
    for name, spec in registry.credentials.items():
        provider = load_provider(spec.provider)
        for environment in _sources(registry, name):
            for role in spec.roles:
                row = partial(
                    CredentialStatus,
                    credential=name,
                    environment=environment,
                    role=role,
                )
                try:
                    credential = provider.get(
                        _request(registry, name, environment, role, interactive=False)
                    )
                except UnavailableError:
                    continue
                except NotLoggedInError as error:
                    yield row(state="not_logged_in", message=str(error))
                except GerefaError as error:
                    yield row(state="error", message=str(error))
                else:
                    yield row(state="valid", expires_at=credential.expires_at)


def _expiry(expires_at: datetime | None) -> str:
    if expires_at is None:
        return "no expiry reported"
    return f"until {expires_at.astimezone():%Y-%m-%d %H:%M}"


def add_commands(app: App, name: str, registry: Registry, interactive: bool) -> None:
    """Add `login` and `status` to a distribution's command."""

    @app.command(name="login")
    def login(
        credential: str,
        *,
        env: str | None = None,
        role: str | None = None,
    ) -> None:
        """Log in before you need to. Commands log in by themselves when they have to.

        :param credential: The credential to get. `status` lists them.
        :param env: The environment to log in to.
        :param role: The role to log in as.
        """
        if credential not in registry.credentials:
            known = ", ".join(registry.credentials) or "none are set up"
            msg = f"unknown credential {credential!r}. Choose from: {known}"
            raise UsageError(msg)
        spec = registry.credentials[credential]
        sources = _sources(registry, credential)
        if env is None and len(sources) == 1:
            env = sources[0]
        env = _one_of("--env", env, sources)
        role = _one_of("--role", role or spec.default_role, spec.roles)
        provider = load_provider(spec.provider)
        try:
            found = provider.get(_request(registry, credential, env, role, interactive))
        except NotLoggedInError as error:
            if interactive or not error.login:
                raise
            # The usual hint would name the command that just ran.
            msg = f"{error}. Run this again in a terminal, outside CI"
            raise GerefaError(msg) from error
        print(
            f"{name}: {credential} for {env} as {role}, {_expiry(found.expires_at)}",
            file=sys.stderr,
        )

    @app.command(name="status")
    def status(
        *, json_output: Annotated[bool, Parameter("--json", negative=())] = False
    ) -> int:
        """Show which credentials are valid and when they expire. Never logs in."""
        found = list(statuses(registry))
        if json_output:
            rows = [row.model_dump(mode="json") for row in found]
            print(json.dumps({"credentials": rows}, indent=2))
        else:
            for row in found:
                text = {
                    "valid": f"valid {_expiry(row.expires_at)}",
                    "not_logged_in": "not logged in",
                    "error": f"error: {row.message}",
                }[row.state]
                print(f"{row.credential}  {row.environment}  {row.role}  {text}")
        return 1 if any(row.state == "error" for row in found) else 0
