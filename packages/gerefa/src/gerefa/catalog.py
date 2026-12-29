"""The commands that repos declare in `[tool.gerefa.commands]`.

This reads TOML and nothing else. No repo code is imported, so listing commands
is fast and can't fail because of a repo's dependencies.
"""

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, ValidationError, field_validator, model_validator

from gerefa.config import Settings
from gerefa.errors import GerefaError
from gerefa.registry import TARGET_ENVIRONMENT, Model, Registry

type Effect = Literal["read", "write", "destructive"]
type EnvironmentMode = Literal["none", "single", "pair", "all"]

COMMAND_NAME = re.compile(r"[a-z][a-z0-9-]*( [a-z][a-z0-9-]*)+")
IMPORT_TARGET = re.compile(r"[A-Za-z_][\w.]*:[A-Za-z_]\w*")
SCRIPT_PREFIX = "script:"
SCRIPT_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]*")


class EnvironmentRule(Model):
    """Which environments a command accepts.

    `none` has no environment, `single` acts on one, `pair` moves something from
    one to another, and `all` covers every environment in one run.
    """

    mode: EnvironmentMode = "none"
    allowed: list[str] = Field(default_factory=list)
    default: str | None = None
    # A second environment to read data from, e.g. local compute on QA data.
    data_allowed: list[str] = Field(default_factory=list)
    data_default: str | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.mode in {"single", "pair"} and not self.allowed:
            msg = f"mode {self.mode!r} needs `allowed`"
            raise ValueError(msg)
        if self.mode in {"none", "all"} and self.allowed:
            msg = f"mode {self.mode!r} can't have `allowed`"
            raise ValueError(msg)
        if self.mode != "single" and (self.default or self.data_allowed):
            msg = "`default` and `data_allowed` need mode 'single'"
            raise ValueError(msg)
        if self.default and self.default not in self.allowed:
            msg = f"default {self.default!r} is not in `allowed`"
            raise ValueError(msg)
        if self.data_default and self.data_default not in self.data_allowed:
            msg = f"data_default {self.data_default!r} is not in `data_allowed`"
            raise ValueError(msg)
        return self


class CredentialUse(Model):
    """A credential a command needs, with the role it asks for."""

    name: str
    role: str | None = None


class CommandSpec(Model):
    """One entry in a repo's `[tool.gerefa.commands]` table."""

    run: str
    help: str
    effect: Effect
    project: str = "."
    args: list[str] = Field(default_factory=list)
    env: EnvironmentRule = Field(default_factory=EnvironmentRule)
    credentials: list[CredentialUse] = Field(default_factory=list)

    @field_validator("credentials", mode="before")
    @classmethod
    def _allow_names(cls, value: object) -> object:
        if isinstance(value, list):
            return [{"name": v} if isinstance(v, str) else v for v in value]
        return value

    @field_validator("run")
    @classmethod
    def _runnable(cls, value: str) -> str:
        script = value.removeprefix(SCRIPT_PREFIX)
        if script != value:
            if not SCRIPT_NAME.fullmatch(script):
                msg = "`script:` needs the name of a console script"
                raise ValueError(msg)
        elif not IMPORT_TARGET.fullmatch(value):
            msg = "`run` must be `module:attribute` or `script:<name>`"
            raise ValueError(msg)
        return value

    @field_validator("project")
    @classmethod
    def _inside_checkout(cls, value: str) -> str:
        if Path(value).is_absolute() or ".." in Path(value).parts:
            msg = "`project` must be a path inside the repo"
            raise ValueError(msg)
        return value


@dataclass(frozen=True)
class Command:
    """A declared command and the checkout it came from."""

    name: str
    repo: str
    checkout: Path
    spec: CommandSpec

    @property
    def words(self) -> tuple[str, ...]:
        """The command name as command-line tokens."""
        return tuple(self.name.split())


@dataclass(frozen=True)
class Problem:
    """A declaration that can't be used."""

    repo: str
    message: str
    # The declared name, when the problem is with one command.
    command: str | None = None


@dataclass
class Catalog:
    """Every usable command, and what is missing or broken."""

    commands: dict[str, Command] = field(default_factory=dict)
    problems: list[Problem] = field(default_factory=list)
    missing_repos: list[str] = field(default_factory=list)

    def match(self, tokens: list[str]) -> tuple[Command, list[str]] | None:
        """Find the longest command name that starts the token list.

        A broken declaration matches too, and raises. Otherwise its tokens would
        run a shorter command by mistake.
        """
        broken = {p.command: p for p in self.problems if p.command}
        for count in range(len(tokens), 0, -1):
            name = " ".join(tokens[:count])
            if name in self.commands:
                return self.commands[name], tokens[count:]
            if name in broken:
                problem = broken[name]
                msg = f"`{name}` in {problem.repo} is broken: {problem.message}"
                raise GerefaError(msg)
        return None


def _check(name: str, repo: str, spec: CommandSpec, registry: Registry) -> str | None:
    """Return why a command can't be used with this registry, or None."""
    if not COMMAND_NAME.fullmatch(name):
        return "a name is a group and at least one more word, in lower case"
    group = name.split()[0]
    if group not in registry.groups:
        return f"unknown group {group!r}"
    if repo not in registry.groups[group].repos:
        return f"this repo can't add commands to group {group!r}"
    named = {*spec.env.allowed, *spec.env.data_allowed}
    if unknown := named - set(registry.environments):
        return f"unknown environments {sorted(unknown)}"
    for use in spec.credentials:
        credential = registry.credentials.get(use.name)
        if credential is None:
            return f"unknown credential {use.name!r}"
        if use.role and use.role not in credential.roles:
            return f"credential {use.name!r} has no role {use.role!r}"
        if credential.environment == TARGET_ENVIRONMENT and spec.env.mode not in {
            "single",
            "pair",
        }:
            return f"credential {use.name!r} follows --env, which mode {spec.env.mode!r} doesn't have"
    return None


def load_catalog(registry: Registry, settings: Settings) -> Catalog:
    """Read every checked-out repo's declarations.

    A bad declaration is recorded as a problem, so that it can't stop the other
    repos' commands from working.
    """
    catalog = Catalog()
    for repo in registry.repos:
        checkout = settings.checkout(repo)
        manifest = checkout / "pyproject.toml"
        if not manifest.is_file():
            # Some repos are only listed so that setup can clone them.
            if any(repo in group.repos for group in registry.groups.values()):
                catalog.missing_repos.append(repo)
            continue
        try:
            tool = tomllib.loads(manifest.read_text("utf-8")).get("tool", {})
            declared = dict(tool.get("gerefa", {}).get("commands", {}))
        except (OSError, ValueError, AttributeError, TypeError) as error:
            catalog.problems.append(Problem(repo, f"can't read {manifest}: {error}"))
            continue
        for name, raw in declared.items():
            try:
                spec = CommandSpec.model_validate(raw)
            except ValidationError as error:
                reasons = "; ".join(e["msg"] for e in error.errors())
                catalog.problems.append(Problem(repo, f"{name!r}: {reasons}", name))
                continue
            reason = _check(name, repo, spec, registry)
            if reason is None and name in catalog.commands:
                reason = f"already declared by {catalog.commands[name].repo}"
            if reason:
                catalog.problems.append(Problem(repo, f"{name!r}: {reason}", name))
                continue
            catalog.commands[name] = Command(name, repo, checkout, spec)
    return catalog
