"""Run a repo's command in that repo's own environment."""

import json
import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from gerefa import beside
from gerefa.catalog import Command, CredentialUse
from gerefa.config import Settings
from gerefa.credentials import (
    CredentialProvider,
    CredentialRequest,
    WorksBeside,
    load_provider,
)
from gerefa.errors import GerefaError, UsageError
from gerefa.registry import TARGET_ENVIRONMENT, Registry

# Runs a command without needing gerefa in the repo's environment. Console scripts
# go through here too, because `uv run <name>.py` runs a file from the caller's
# directory.
BOOTSTRAP = """
import asyncio, importlib, importlib.metadata, inspect, sys
target = sys.argv[1]
sys.argv = sys.argv[2:]
script = target.removeprefix("script:")
if script != target:
    found = list(importlib.metadata.entry_points(group="console_scripts", name=script))
    if not found:
        sys.exit(f"no console script named {script!r} in this project")
    sys.argv[0] = script
    function = found[0].load()
else:
    module, name = target.split(":")
    function = getattr(importlib.import_module(module), name)
result = function()
if inspect.iscoroutine(result):
    result = asyncio.run(result)
sys.exit(result if isinstance(result, int) else 0)
"""
HELP_FLAGS = {"--help", "-h"}
APPLY_FLAG = "--apply"


@dataclass(frozen=True)
class Invocation:
    """A process to start."""

    argv: list[str]
    environ: dict[str, str] = field(repr=False)
    notice: str | None = None
    # What credentials do while the process runs.
    works: tuple[beside.Work, ...] = ()


def _take_options(
    tokens: list[str], names: set[str]
) -> tuple[dict[str, str], list[str]]:
    """Remove the options gerefa owns. Everything after `--` belongs to the command."""
    found: dict[str, str] = {}
    rest: list[str] = []
    remaining = iter(tokens)
    for token in remaining:
        if token == "--":
            rest += [token, *remaining]
            break
        name, separator, value = token.partition("=")
        if name not in names:
            rest.append(token)
            continue
        if not separator:
            value = next(remaining, "")
        if not value or value.startswith("-"):
            msg = f"{name} needs a value"
            raise UsageError(msg)
        if name in found:
            msg = f"{name} was given twice"
            raise UsageError(msg)
        found[name] = value
    return found, rest


def choose(option: str, value: str | None, allowed: list[str]) -> str:
    """Return the value of an option that takes one of a few choices."""
    choices = ", ".join(allowed)
    if value is None:
        msg = f"{option} is required: {choices}"
        raise UsageError(msg)
    if value not in allowed:
        msg = f"{option} can't be {value!r} for this command. Choose from: {choices}"
        raise UsageError(msg)
    return value


def _environments(command: Command, options: dict[str, str]) -> dict[str, str]:
    """Map each part an environment plays (target, from, to, data) to its name."""
    rule = command.spec.env
    if rule.mode == "single":
        chosen = {
            "target": choose("--env", options.get("--env", rule.default), rule.allowed)
        }
        if rule.data_allowed:
            data = options.get("--data-env", rule.data_default)
            chosen["data"] = choose("--data-env", data, rule.data_allowed)
        return chosen
    if "--env" in options:
        msg = f"`{command.name}` doesn't take --env"
        raise UsageError(msg)
    if rule.mode == "pair":
        chosen = {
            "from": choose("--from", options.get("--from"), rule.allowed),
            "to": choose("--to", options.get("--to"), rule.allowed),
        }
        if chosen["from"] == chosen["to"]:
            msg = "--from and --to must be different environments"
            raise UsageError(msg)
        return chosen
    return {}


def _credentials(
    uses: list[CredentialUse],
    environments: dict[str, str],
    registry: Registry,
    interactive: bool,
    provider: Callable[[str], CredentialProvider],
) -> tuple[dict[str, str], list[str], list[str], list[beside.Work]]:
    """Get each credential, what it clears and does, and where each one came from."""
    variables: dict[str, str] = {}
    sources: list[str] = []
    clears: list[str] = []
    works: list[beside.Work] = []
    kubeconfig = registry.clusters.kubeconfig if registry.clusters else None
    for use in uses:
        spec = registry.credentials[use.name]
        role = use.role or spec.default_role
        if spec.environment != TARGET_ENVIRONMENT:
            wanted = {"": spec.environment}
        elif "target" in environments:
            wanted = {"": environments["target"]}
        else:
            wanted = {f"_{part.upper()}": environments[part] for part in ("from", "to")}
        for suffix, environment in wanted.items():
            source = provider(spec.provider)
            request = CredentialRequest(
                name=use.name,
                environment=environment,
                role=role,
                interactive=interactive,
                settings=spec.settings,
                services=registry.endpoints(environment) | registry.shared(),
                kubeconfig=kubeconfig,
            )
            credential = source.get(request)
            clears += credential.clears
            if isinstance(source, WorksBeside):
                works.append(beside.Work(spec.provider, suffix, request))
            for name, value in credential.variables.items():
                variable = f"{name}{suffix}"
                if variable in variables:
                    msg = f"two credentials of this command both set {variable}"
                    raise GerefaError(msg)
                variables[variable] = value
            sources.append(f"{use.name} from {environment} as {role}")
    return variables, clears, sources, works


def prepare(
    command: Command,
    tokens: list[str],
    registry: Registry,
    settings: Settings,
    *,
    environ: Mapping[str, str] = os.environ,
    interactive: bool = False,
    provider: Callable[[str], CredentialProvider] = load_provider,
) -> Invocation:
    """Work out the process that runs a command."""
    spec = command.spec
    names = {"--env"}
    if spec.env.mode == "pair":
        names |= {"--from", "--to"}
    if spec.env.data_allowed:
        names.add("--data-env")
    options, rest = _take_options(tokens, names)
    own = rest[: rest.index("--")] if "--" in rest else rest
    asks_help = bool(HELP_FLAGS & set(own))

    # The caller's virtual environment and the variables of an outer gerefa run
    # must not reach this command.
    child = {
        name: value
        for name, value in environ.items()
        if name != "VIRTUAL_ENV" and not name.startswith("GEREFA_")
    }
    child["GEREFA_WORKSPACE_ROOT"] = str(settings.workspace_root)
    if spec.effect == "destructive":
        child["GEREFA_APPLY"] = "1" if APPLY_FLAG in own and not asks_help else "0"
    notice = None
    works: list[beside.Work] = []
    args = list(spec.args)

    # Help has to work before a login, and without choosing an environment.
    if not asks_help:
        environments = _environments(command, options)
        for part, environment in environments.items():
            variable = (
                "GEREFA_ENV" if part == "target" else f"GEREFA_ENV_{part.upper()}"
            )
            child[variable] = environment
            args = [arg.replace(f"{{{part}}}", environment) for arg in args]
        parts = environments
        if spec.env.mode == "all":
            parts = {name: name for name in registry.environments}
        child["GEREFA_CONTEXT"] = json.dumps(
            {
                "environments": {
                    part: {"name": name, "services": registry.endpoints(name)}
                    for part, name in parts.items()
                },
                "shared": registry.shared(),
            }
        )
        variables, clears, sources, works = _credentials(
            spec.credentials, environments, registry, interactive, provider
        )
        child = {
            name: value
            for name, value in child.items()
            if not any(fnmatchcase(name, pattern) for pattern in clears)
        }
        child |= variables
        shown = [f"{part}: {name}" for part, name in environments.items()]
        if sources:
            shown.append(f"credentials: {', '.join(sources)}")
        notice = "; ".join(shown) or None

    project = command.checkout / spec.project
    argv = ["uv", "run", "--project", str(project), "--frozen", "--"]
    # -P keeps the current directory off sys.path, where a stray json.py would
    # otherwise be imported in place of the real one.
    argv += ["python", "-P", "-c", BOOTSTRAP, spec.run, command.name]
    return Invocation([*argv, *args, *rest], child, notice, tuple(works))


def execute(invocation: Invocation, name: str) -> None:
    """Replace this process, so output, signals and the exit code are the command's."""
    if invocation.notice:
        print(f"{name}: {invocation.notice}", file=sys.stderr, flush=True)
    environ = invocation.environ
    if invocation.works:
        environ = environ | beside.start(invocation.works)
    try:
        os.execvpe(invocation.argv[0], invocation.argv, environ)
    except FileNotFoundError as error:
        msg = f"can't run {invocation.argv[0]}. Is it installed?"
        raise GerefaError(msg) from error
