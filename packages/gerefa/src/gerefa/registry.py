"""The schema for an organization's data: environments, services and credentials.

The core defines the shape and holds no values. A distribution ships a TOML file
that is validated here.
"""

import tomllib
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Self

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from gerefa.errors import GerefaError

type Scalar = str | int | bool
type Endpoint = dict[str, Scalar]

TARGET_ENVIRONMENT = "target"
# A repo's command runs first, so it could otherwise stand in for one of these.
CORE_COMMANDS = {"cluster", "commands", "login", "status"}


class Model(BaseModel):
    """Reject unknown keys, so a typo in a data file is an error."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class Group(Model):
    """A top-level command group and the repos that may add commands to it."""

    help: str
    repos: list[str] = Field(default_factory=list)


class Service(Model):
    """Where a service lives, either per environment or as one shared instance."""

    environments: dict[str, Endpoint] = Field(default_factory=dict)
    shared: Endpoint | None = None

    @model_validator(mode="after")
    def _one_kind(self) -> Self:
        if bool(self.environments) == (self.shared is not None):
            msg = "set either `environments` or `shared`"
            raise ValueError(msg)
        return self


class CredentialSpec(Model):
    """How to get a credential.

    `environment` is where the credential comes from, which isn't always the
    environment the command acts on. "target" follows the command.
    """

    provider: str
    environment: str = TARGET_ENVIRONMENT
    roles: list[str] = Field(min_length=1)
    default_role: str
    settings: dict[str, Scalar] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _known_default(self) -> Self:
        if self.default_role not in self.roles:
            msg = f"default_role {self.default_role!r} is not in roles"
            raise ValueError(msg)
        return self


class Clusters(Model):
    """The EKS clusters of one AWS account, and how to get access to them."""

    # Gives AWS credentials. Its environment has to be a fixed one.
    credential: str
    region: str
    kubeconfig: str
    # The credential's role that can only read.
    readonly_role: str
    # The start of the IAM role name that has admin access, in which `{cluster}`
    # stands for the cluster. Without it there is no admin access.
    admin_role_prefix: str | None = None
    # The path of the script whose kubeconfig entries these commands replace.
    replaces: str | None = None


class Registry(Model):
    """Everything the core needs to know about one organization."""

    workspace_root: str
    environments: dict[str, str]
    repos: dict[str, str]
    groups: dict[str, Group]
    services: dict[str, Service] = Field(default_factory=dict)
    credentials: dict[str, CredentialSpec] = Field(default_factory=dict)
    clusters: Clusters | None = None

    @model_validator(mode="after")
    def _references_exist(self) -> Self:
        if TARGET_ENVIRONMENT in self.environments:
            msg = f"{TARGET_ENVIRONMENT!r} is reserved and can't name an environment"
            raise ValueError(msg)
        if taken := CORE_COMMANDS & set(self.groups):
            msg = (
                f"these commands belong to gerefa and can't be groups: {sorted(taken)}"
            )
            raise ValueError(msg)
        for name, group in self.groups.items():
            if unknown := set(group.repos) - set(self.repos):
                msg = f"group {name!r} names unknown repos: {sorted(unknown)}"
                raise ValueError(msg)
        for name, service in self.services.items():
            if unknown := set(service.environments) - set(self.environments):
                msg = f"service {name!r} names unknown environments: {sorted(unknown)}"
                raise ValueError(msg)
        for name, credential in self.credentials.items():
            if credential.environment not in {TARGET_ENVIRONMENT, *self.environments}:
                msg = f"credential {name!r} names unknown environment {credential.environment!r}"
                raise ValueError(msg)
        self._check_clusters()
        return self

    def _check_clusters(self) -> None:
        if self.clusters is None:
            return
        name = self.clusters.credential
        credential = self.credentials.get(name)
        if credential is None or credential.environment == TARGET_ENVIRONMENT:
            msg = f"clusters need a credential with a fixed environment, not {name!r}"
            raise ValueError(msg)
        if self.clusters.readonly_role not in credential.roles:
            msg = f"readonly_role {self.clusters.readonly_role!r} is not in {name}'s roles"
            raise ValueError(msg)

    def endpoints(self, environment: str) -> dict[str, Endpoint]:
        """Return the services that have an instance in this environment."""
        return {
            name: service.environments[environment]
            for name, service in self.services.items()
            if environment in service.environments
        }

    def shared(self) -> dict[str, Endpoint]:
        """Return the services with one instance for every environment."""
        return {
            name: service.shared
            for name, service in self.services.items()
            if service.shared is not None
        }


def load_registry(source: Traversable | Path) -> Registry:
    """Read and validate a distribution's registry file."""
    try:
        return Registry.model_validate(tomllib.loads(source.read_text("utf-8")))
    except (OSError, tomllib.TOMLDecodeError, ValidationError) as error:
        msg = f"invalid registry {source}: {error}"
        raise GerefaError(msg) from error
