"""The schema for an organization's data: environments, services and credentials.

The core defines the shape and holds no values. A distribution ships a TOML file
that is validated here.
"""

import tomllib
from collections.abc import Sequence
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Self

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_validator,
)

from gerefa.errors import GerefaError

type Scalar = str | int | bool
type Endpoint = dict[str, Scalar]

TARGET_ENVIRONMENT = "target"
# A repo's command runs first, so it could otherwise stand in for one of these.
CORE_COMMANDS = {"cluster", "commands", "doctor", "login", "setup", "status"}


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


def version_parts(version: str) -> tuple[int, ...]:
    """Split a version for comparing, without trailing zeros: 5.9.0 equals 5.9."""
    parts = [int(part) for part in version.split(".")]
    while parts and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


class Tool(Model):
    """A program people need, by the name they run."""

    # What setup installs. Without it, the tool is only checked.
    version: str | None = None
    # The oldest version that works.
    minimum: str | None = None
    # mise's name for it, if that is different.
    mise: str | None = None
    # The system package that has it, for a tool that mise doesn't install.
    package: str | None = None
    version_args: list[str] = Field(default_factory=lambda: ["--version"])

    @field_validator("minimum")
    @classmethod
    def _numbers(cls, value: str | None) -> str | None:
        if value is not None:
            version_parts(value)
        return value


class LoginUse(Model):
    """A credential that people with a profile need every day."""

    name: str
    environment: str
    role: str | None = None


class Profile(Model):
    """What one kind of work needs on a machine. Profiles can be combined."""

    help: str = ""
    tools: list[str] = Field(default_factory=list)
    repos: list[str] = Field(default_factory=list)
    docker: bool = False
    # Names that must point at this machine.
    hosts: list[str] = Field(default_factory=list)
    credentials: list[LoginUse] = Field(default_factory=list)
    # What to do after setup.
    next_steps: list[str] = Field(default_factory=list)

    @classmethod
    def combine(cls, profiles: Sequence[Self]) -> Self:
        """Return everything that any of these profiles needs, without repeats."""
        combined: dict[str, object] = {"docker": any(p.docker for p in profiles)}
        for name in cls.model_fields.keys() - {"help", "docker"}:
            values: list[object] = []
            for profile in profiles:
                values += [v for v in getattr(profile, name) if v not in values]
            combined[name] = values
        return cls.model_validate(combined)


class Machine(Model):
    """What `doctor` checks and `setup` installs."""

    tools: dict[str, Tool] = Field(default_factory=dict)
    # Installed on Linux where Docker is missing, by ID from /etc/os-release, or ID
    # and release, e.g. `debian-12`. An empty list gives advice instead.
    docker_packages: dict[str, list[str]] = Field(default_factory=dict)
    docker_memory_gb: int = 0
    # A certificate that browsers and tools here must trust, once it exists.
    root_certificate: str | None = None
    # Ports that must be free at some moment, and what uses each one.
    ports: dict[int, str] = Field(default_factory=dict)
    # What to run when `hosts` or `root_certificate` isn't set up.
    stack_setup: str | None = None


class Registry(Model):
    """Everything the core needs to know about one organization."""

    workspace_root: str
    environments: dict[str, str]
    repos: dict[str, str]
    groups: dict[str, Group]
    services: dict[str, Service] = Field(default_factory=dict)
    credentials: dict[str, CredentialSpec] = Field(default_factory=dict)
    clusters: Clusters | None = None
    machine: Machine = Field(default_factory=Machine)
    profiles: dict[str, Profile] = Field(default_factory=dict)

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
        self._check_profiles()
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

    def _check_profiles(self) -> None:
        for name, profile in self.profiles.items():
            for kind, wanted, known in (
                ("tools", profile.tools, self.machine.tools),
                ("repos", profile.repos, self.repos),
                (
                    "credentials",
                    [c.name for c in profile.credentials],
                    self.credentials,
                ),
            ):
                if unknown := set(wanted) - set(known):
                    msg = f"profile {name!r} names unknown {kind}: {sorted(unknown)}"
                    raise ValueError(msg)
            for use in profile.credentials:
                spec = self.credentials[use.name]
                sources = (
                    set(self.environments)
                    if spec.environment == TARGET_ENVIRONMENT
                    else {spec.environment}
                )
                if use.environment not in sources or (
                    use.role and use.role not in spec.roles
                ):
                    msg = f"profile {name!r}: {use.name!r} has no such environment or role"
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
