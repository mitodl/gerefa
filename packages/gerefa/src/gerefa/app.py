"""Build and run a distribution's command."""

import json
import os
import sys
from dataclasses import dataclass
from importlib.metadata import entry_points
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import Annotated

from cyclopts import App, CycloptsError, Parameter

from gerefa import clusters, doctor, login, setup
from gerefa.catalog import Catalog, load_catalog
from gerefa.config import Settings, load_settings
from gerefa.dispatch import execute, prepare
from gerefa.errors import GerefaError, NotLoggedInError
from gerefa.registry import Registry, load_registry

EXTENSION_GROUP = "gerefa.extensions"
USAGE_ERROR = 2


@dataclass(frozen=True)
class Distribution:
    """One organization's command: its name and its data."""

    name: str
    registry: Traversable | Path
    # Other variables that hold the workspace root. They are read as settings
    # and set for commands.
    workspace_variables: tuple[str, ...] = ()


def catalog_data(catalog: Catalog) -> dict[str, object]:
    """Describe every command for a program to read."""
    return {
        "commands": [
            {
                "name": command.name,
                "repo": command.repo,
                **command.spec.model_dump(include={"help", "effect", "env"}),
                "credentials": [u.model_dump() for u in command.spec.credentials],
            }
            for _, command in sorted(catalog.commands.items())
        ],
        "problems": [{"repo": p.repo, "message": p.message} for p in catalog.problems],
        "missing_repos": catalog.missing_repos,
    }


def build_app(
    name: str,
    registry: Registry,
    settings: Settings,
    catalog: Catalog,
    *,
    interactive: bool = False,
) -> App:
    """Build the help tree and the core's own commands.

    Repo commands appear here for help only. `main` runs them before cyclopts sees
    the arguments, so that each one parses its own.
    """
    app = App(name=name, help="Run your organization's tools.", version_flags=[])
    for group_name, group in registry.groups.items():
        absent = [r for r in group.repos if r in catalog.missing_repos]
        epilogue = "".join(
            f"\n\nMore commands may be in {repo}. Clone it to {settings.checkout(repo)}."
            for repo in absent
        )
        app.command(App(name=group_name, help=group.help + epilogue))
    # Shortest first, so a parent keeps its own help text.
    for command in sorted(catalog.commands.values(), key=lambda c: len(c.words)):
        parent = app
        *parents, last = command.words
        for word in parents:
            if word not in parent:
                parent.command(App(name=word))
            parent = parent[word]
        if last not in parent:
            parent.command(App(name=last, help=command.spec.help))

    @app.command(name="commands")
    def commands(
        *, json_output: Annotated[bool, Parameter("--json", negative=())] = False
    ) -> int:
        """List every command, the repo that owns it, and what it needs."""
        data = catalog_data(catalog)
        if json_output:
            print(json.dumps(data, indent=2))
        else:
            for command in sorted(catalog.commands.values(), key=lambda c: c.name):
                spec = command.spec
                print(
                    f"{name} {command.name}  [{command.repo}, {spec.effect}]  {spec.help}"
                )
        for problem in catalog.problems:
            print(f"{name}: {problem.repo}: {problem.message}", file=sys.stderr)
        if catalog.missing_repos:
            print(
                f"{name}: not checked out: {', '.join(catalog.missing_repos)}",
                file=sys.stderr,
            )
        return 1 if catalog.problems else 0

    login.add_commands(app, name, registry, interactive)
    clusters.add_commands(app, name, registry, interactive)
    doctor.add_commands(app, name, registry, settings)
    setup.add_commands(app, name, registry, settings, interactive)

    for extension in entry_points(group=EXTENSION_GROUP):
        if extension.name in app:
            msg = f"extension {extension.value!r} can't replace the {extension.name!r} command"
            raise GerefaError(msg)
        package = extension.dist.name if extension.dist else extension.value
        app.command(extension.value, name=extension.name, help=f"From {package}")
    return app


def main(distribution: Distribution, tokens: list[str]) -> int:
    """Run one command line and return the exit code."""
    name = distribution.name
    try:
        registry = load_registry(distribution.registry)
        settings = load_settings(name, registry, distribution.workspace_variables)
        catalog = load_catalog(registry, settings)
        interactive = sys.stdin.isatty() and not os.environ.get("CI")
        if found := catalog.match(tokens):
            command, rest = found
            environ = dict(os.environ)
            for variable in distribution.workspace_variables:
                environ[variable] = str(settings.workspace_root)
            execute(
                prepare(
                    command,
                    rest,
                    registry,
                    settings,
                    environ=environ,
                    interactive=interactive,
                ),
                name,
            )
        app = build_app(name, registry, settings, catalog, interactive=interactive)
        result = app(tokens, exit_on_error=False)
        return result if isinstance(result, int) else 0
    except CycloptsError:
        # cyclopts has already printed the message.
        return USAGE_ERROR
    except ImportError as error:
        print(f"{name}: an extension can't be loaded: {error}", file=sys.stderr)
        return USAGE_ERROR
    except NotLoggedInError as error:
        hint = f". Run `{name} {error.login}`" if error.login else ""
        print(f"{name}: {error}{hint}", file=sys.stderr)
        return USAGE_ERROR
    except GerefaError as error:
        print(f"{name}: {error}", file=sys.stderr)
        return USAGE_ERROR


def run(distribution: Distribution) -> None:
    """Console-script entry point."""
    sys.exit(main(distribution, sys.argv[1:]))
