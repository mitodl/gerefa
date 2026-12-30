"""`setup`: install what a profile needs, and clone its repos.

Each step works out what it would change first. The whole plan is shown before
anything happens, and a step with nothing to change isn't in it.
"""

import getpass
import grp
import json
import os
import shutil
import subprocess
import sys
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Annotated, Any

from cyclopts import App, Parameter

from gerefa.cache import write_private
from gerefa.config import Settings
from gerefa.credentials import load_provider
from gerefa.errors import GerefaError, NotLoggedInError, UsageError
from gerefa.login import request_for
from gerefa.machine import (
    COMPOSE_ADVICE,
    MISE_ADVICE,
    VERSION,
    Platform,
    chosen_profile,
    docker_failure,
    has_compose,
    probe,
    search_path,
    tool_states,
)
from gerefa.registry import Profile, Registry, version_parts

# It runs in its own environment, because it brings gevent and paramiko along.
PYINFRA = "pyinfra==3.12.0"
DEPLOY = Path(__file__).parent / "deploys" / "system.py"
HOOK_CONFIGS = ("prek.toml", ".pre-commit-config.yaml", ".pre-commit-config.yml")
STDERR = 2
SYSTEMD = Path("/run/systemd/system")
# prek uses git's own hook settings from this version, whatever core.hooksPath says.
GIT_WITH_CONFIG_HOOKS = (2, 54)


@dataclass(frozen=True)
class Step:
    """Something to change."""

    summary: str
    run: Callable[[], None]


def _run(argv: list[str], *, cwd: Path | None = None, **extra: str) -> None:
    """Run a program with this terminal, and stop setup if it fails."""
    environ = {**os.environ, "PATH": search_path(), **extra}
    environ.pop("VIRTUAL_ENV", None)
    program = shutil.which(argv[0], path=environ["PATH"])
    if program is None:
        msg = f"can't run {argv[0]}. Is it installed?"
        raise GerefaError(msg)
    # Standard output is for data, and this is progress.
    done = subprocess.run(
        [program, *argv[1:]],
        cwd=cwd or Path.home(),
        env=environ,
        stdout=STDERR,
        check=False,
    )
    if done.returncode:
        msg = f"`{' '.join(argv[:3])}` failed with exit code {done.returncode}"
        raise GerefaError(msg)


def _for_platform(lists: dict[str, list[str]], here: Platform) -> list[str]:
    """Return the first list that fits, from the exact distribution to its base."""
    return next((lists[name] for name in here.names if name in lists), [])


def _pyinfra(wanted: dict[str, Any], *flags: str) -> tuple[list[str], dict[str, str]]:
    argv = ["uv", "tool", "run", "--from", PYINFRA, "pyinfra", "@local", DEPLOY.name]
    return [*argv, *flags], {"GEREFA_SYSTEM": json.dumps(wanted)}


def _outside(members: list[str]) -> bool:
    return os.geteuid() != 0 and getpass.getuser() not in members


def _docker_needs(
    registry: Registry, here: Platform, failure: str, advice: list[str]
) -> dict[str, Any]:
    """Return what to install or change for Docker, or add advice."""
    try:
        members = grp.getgrnam("docker").gr_mem
    except KeyError:
        members = None
    if shutil.which("docker"):
        # Only a refusal by the local daemon is ours to fix. It may be stopped on
        # purpose, or be on another machine.
        if "permission denied" not in failure.lower() or "docker.sock" not in failure:
            advice.append("Start Docker")
            return {}
        if members is None:
            advice.append(
                "Give yourself access to Docker: "
                "https://docs.docker.com/engine/install/linux-postinstall/"
            )
            return {}
        advice.append("Log out and in again, so that you can use Docker")
        return {"docker_user": getpass.getuser()} if _outside(members) else {}
    added = _for_platform(registry.machine.docker_packages, here)
    if here.wsl:
        advice.append(
            "Install Docker Desktop on Windows, and turn on this distribution under "
            "Settings > Resources > WSL integration"
        )
    elif here.macos:
        advice.append("Install and start OrbStack or Docker Desktop")
    elif not added:
        advice.append("Install Docker Engine: https://docs.docker.com/engine/install/")
    else:
        advice.append("Log out and in again, so that you can use Docker")
        return {
            "packages": added,
            "docker_user": getpass.getuser() if _outside(members or []) else None,
            "docker_service": SYSTEMD.exists(),
        }
    return {}


def system_steps(
    registry: Registry, profile: Profile, here: Platform, advice: list[str]
) -> list[Step]:
    """Install system packages and Docker, and say what a person has to do."""
    machine = registry.machine
    if here.manager == "brew" and shutil.which("brew") is None:
        msg = "install Homebrew first: https://brew.sh"
        raise GerefaError(msg)
    states = tool_states(machine, profile.tools)
    packages = [s.tool.package for s in states if s.problem and s.tool.package]
    wants_mise = any(s.problem and s.tool.version for s in states)
    no_mise = wants_mise and shutil.which("mise", path=search_path()) is None
    if no_mise:
        packages += (
            ["ca-certificates", "extrepo"] if here.manager == "apt" else ["mise"]
        )
    docker: dict[str, Any] = {}
    if profile.docker:
        if failure := docker_failure():
            docker = _docker_needs(registry, here, failure, advice)
            packages += docker.pop("packages", [])
        elif not has_compose():
            # Which package fits depends on where this Docker came from. A
            # distribution's own can replace Docker's.
            advice.append(COMPOSE_ADVICE)
    wanted: dict[str, Any] = {
        "manager": here.manager,
        "packages": packages,
        "extrepo_mise": no_mise and here.manager == "apt",
        "docker_user": None,
        "docker_service": False,
        "sudo": False,
        **docker,
    }
    if not any(wanted[k] for k in ("packages", "docker_user", "docker_service")):
        return []
    argv, variables = _pyinfra(wanted, "--dry", "--json")
    try:
        done = subprocess.run(
            argv,
            cwd=DEPLOY.parent,
            env={**os.environ, **variables},
            capture_output=True,
            text=True,
            check=False,
        )
    except FileNotFoundError as error:
        msg = "can't run uv. Is it installed?"
        raise GerefaError(msg) from error
    try:
        if done.returncode:
            raise ValueError(done.returncode)
        names = [
            operation["name"]
            for operation in json.loads(done.stdout)["plan"]
            if operation["hosts_with_change"]
            or operation["hosts_with_conditional_change"]
        ]
    except (ValueError, KeyError, TypeError) as error:
        msg = f"can't check the system packages: {done.stderr.strip()[-500:]}"
        raise GerefaError(msg) from error
    if not names:
        return []
    wanted["sudo"] = here.manager != "brew" and os.geteuid() != 0
    argv, variables = _pyinfra(wanted, "--yes")

    def apply() -> None:
        _run(argv, cwd=DEPLOY.parent, **variables)

    if wanted["sudo"]:
        names = [f"{name} (with sudo)" for name in names]
    return [Step("\n".join(names), apply)]


def tools_file(name: str) -> Path:
    """Return the file that tells mise which tools setup installed."""
    config = os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    base = os.environ.get("MISE_CONFIG_DIR") or Path(config) / "mise"
    return Path(base) / "conf.d" / f"{name}.toml"


def _tools_text(name: str, versions: dict[str, str]) -> str:
    lines = [
        f"# Written by `{name} setup`. To use another version of a tool, set it in",
        "# ../config.toml, which mise reads after this file.",
        "[tools]",
        *(f"{json.dumps(t)} = {json.dumps(v)}" for t, v in sorted(versions.items())),
    ]
    return "\n".join(lines) + "\n"


def tool_steps(
    name: str, registry: Registry, profile: Profile, advice: list[str]
) -> list[Step]:
    """Install the tools that are missing or too old, and leave the others alone."""
    path = tools_file(name)
    known = {tool.mise or key: tool for key, tool in registry.machine.tools.items()}
    try:
        text = path.read_text("utf-8")
        before = {str(k): str(v) for k, v in tomllib.loads(text)["tools"].items()}
    except FileNotFoundError:
        before = {}
    except (OSError, ValueError, KeyError, AttributeError) as error:
        msg = f"can't read {path}: {error}"
        raise GerefaError(msg) from error
    # What an earlier setup installed stays, at the version that is pinned now.
    after = {
        tool: known[tool].version or version if tool in known else version
        for tool, version in before.items()
    }
    missing = set()
    for state in tool_states(registry.machine, profile.tools):
        if state.overridden:
            advice.append(f"{state.name}: {state.overridden}")
        elif state.problem and state.tool.version:
            key = state.tool.mise or state.name
            after[key] = state.tool.version
            missing.add(key)
    install = sorted(t for t in after if t in missing or after[t] != before.get(t))
    if not install:
        return []

    def apply() -> None:
        # First, so that a failed download doesn't leave a pin with nothing behind it.
        _run(["mise", "install", *(f"{tool}@{after[tool]}" for tool in install)])
        path.parent.mkdir(parents=True, exist_ok=True)
        write_private(path, _tools_text(name, after))

    listed = ", ".join(f"{tool} {after[tool]}" for tool in install)
    return [Step(f"Install with mise: {listed}", apply)]


def _hook_missing(checkout: Path) -> bool:
    """Whether a repo has hooks to install and nothing in their place."""
    if not any((checkout / name).exists() for name in HOOK_CONFIGS):
        return False

    def git(*words: str) -> str:
        done = probe(["git", "-C", str(checkout), *words])
        return done.stdout.strip() if done and done.returncode == 0 else ""

    # From git 2.54, prek registers itself in git's config and writes no file.
    if git("config", "--local", "--get-all", "prek.managedHook"):
        return False
    folder = git("rev-parse", "--path-format=absolute", "--git-common-dir")
    return bool(folder) and not (Path(folder) / "hooks" / "pre-commit").exists()


def _refuses_hooks(where: Path) -> bool:
    """Whether prek won't install there, because a person keeps hooks of their own."""
    folder = probe(["git", "-C", str(where), "config", "--get", "core.hooksPath"])
    version = probe(["git", "version"])
    if folder is None or folder.returncode or version is None:
        return False
    found = VERSION.search(version.stdout)
    return found is not None and version_parts(found.group()) < GIT_WITH_CONFIG_HOOKS


def repo_steps(
    registry: Registry, settings: Settings, profile: Profile, advice: list[str]
) -> list[Step]:
    """Clone the repos that aren't here, and install each one's hooks."""
    steps = []
    here = [c for r in profile.repos if (c := settings.checkout(r)).exists()]
    refused = any(_refuses_hooks(folder) for folder in [Path.home(), *here])
    if refused and profile.repos:
        advice.append(
            "The repos' commit hooks aren't installed, because git's core.hooksPath "
            "is set. Unset it, or use git 2.54 or newer"
        )

    def install_hooks(checkout: Path) -> None:
        if _hook_missing(checkout) and not _refuses_hooks(checkout):
            # Not from inside the repo, where its own mise file could choose the prek.
            _run(["prek", "-C", str(checkout), "install"])

    for repo in profile.repos:
        checkout = settings.checkout(repo)
        url = registry.repos[repo]
        if (checkout / ".git").exists():
            if _hook_missing(checkout) and not _refuses_hooks(checkout):
                steps.append(
                    Step(
                        f"Install the commit hooks in {checkout}",
                        lambda checkout=checkout: install_hooks(checkout),  # type: ignore[misc]
                    )
                )
            continue
        if checkout.exists() and (not checkout.is_dir() or any(checkout.iterdir())):
            msg = f"{checkout} is in the way of a checkout of {repo}"
            raise GerefaError(msg)

        def clone(url: str = url, checkout: Path = checkout) -> None:
            checkout.parent.mkdir(parents=True, exist_ok=True)
            _run(["git", "clone", url, str(checkout)])
            install_hooks(checkout)

        hooks = "" if refused else ", and install its commit hooks"
        steps.append(Step(f"Clone {url} to {checkout}{hooks}", clone))
    return steps


def login_steps(
    registry: Registry, profile: Profile, advice: list[str]
) -> tuple[list[Step], list[Step]]:
    """Log in to GitHub, which cloning may need, and to the profile's credentials."""
    first: list[Step] = []
    later: list[Step] = []

    def attempt(check: Callable[[], object], name: str) -> None:
        try:
            check()
        except NotLoggedInError:
            raise
        except GerefaError as error:
            # Vault may be down, or need a VPN. The rest of setup doesn't.
            advice.append(f"Log in to {name} later: {error}")

    if "gh" in profile.tools:
        done = probe(["gh", "auth", "status"])
        if done is None or done.returncode:
            first.append(
                Step("Log in to GitHub", lambda: _run(["gh", "auth", "login"]))
            )
    for use in profile.credentials:
        spec = registry.credentials[use.name]
        role = use.role or spec.default_role
        provider = load_provider(spec.provider)
        request = request_for(
            registry, use.name, use.environment, role, interactive=True
        )
        try:
            attempt(partial(provider.expiry, request), use.name)
        except NotLoggedInError:
            later.append(
                Step(
                    f"Log in to {use.name} for {use.environment} as {role}",
                    partial(attempt, partial(provider.get, request), use.name),
                )
            )
    return first, later


def add_commands(
    app: App, name: str, registry: Registry, settings: Settings, interactive: bool
) -> None:
    """Add `setup`, if the registry has any profiles."""
    if not registry.profiles:
        return
    listed = "\n\n".join(f"{key}: {p.help}" for key, p in registry.profiles.items())

    @app.command(name="setup", help_epilogue=listed)
    def setup(
        *,
        profile: list[str] | None = None,
        yes: Annotated[bool, Parameter(negative=())] = False,
    ) -> None:
        """Install what you need to work, and clone the repos. Shows a plan first.

        :param profile: The kind of work to set up for. Repeat it to combine several.
        :param yes: Don't ask before making the changes.
        """
        chosen = chosen_profile(name, registry, settings, profile)
        here = Platform.here()
        if here.manager is None:
            msg = f"setup doesn't support {here.names[0]}. `{name} doctor` lists what you need"
            raise GerefaError(msg)
        if os.geteuid() == 0 and "SUDO_USER" in os.environ:
            msg = (
                "run setup as yourself, without sudo. It asks for sudo when it needs it"
            )
            raise GerefaError(msg)
        advice: list[str] = []
        github, logins = (
            login_steps(registry, chosen, advice) if interactive else ([], [])
        )
        steps = [
            *system_steps(registry, chosen, here, advice),
            *tool_steps(name, registry, chosen, advice),
            *github,
            *repo_steps(registry, settings, chosen, advice),
            *logins,
        ]
        for step in steps:
            for line in step.summary.splitlines():
                print(f"- {line}")
        if not steps:
            print(f"{name}: nothing to change", file=sys.stderr)
        elif not yes:
            if not interactive:
                msg = "nothing was changed. Run this in a terminal, or pass --yes"
                raise UsageError(msg)
            print("Make these changes? [y/N] ", end="", file=sys.stderr, flush=True)
            if sys.stdin.readline().strip().lower() not in {"y", "yes"}:
                msg = "nothing was changed"
                raise UsageError(msg)
        for step in steps:
            step.run()
        if any(s.hidden for s in tool_states(registry.machine, chosen.tools)):
            advice.append(MISE_ADVICE)
        for line in [*advice, *chosen.next_steps, f"Check with `{name} doctor`"]:
            print(f"Next: {line}", file=sys.stderr)
