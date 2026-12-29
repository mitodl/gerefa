"""`doctor`: check that a machine is ready for the work a profile describes."""

import configparser
import ipaddress
import json
import socket
import sys
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

from cyclopts import App, Parameter
from pydantic import BaseModel

from gerefa.clusters import has_replaced
from gerefa.config import Settings
from gerefa.credentials import load_provider
from gerefa.errors import GerefaError, NotLoggedInError
from gerefa.login import request_for
from gerefa.machine import (
    MISE_ADVICE,
    Platform,
    ToolState,
    chosen_profile,
    probe,
    tool_states,
)
from gerefa.registry import Profile, Registry

type State = Literal["ok", "warning", "problem"]

BYTES_PER_GB = 10**9
CONNECT_TIMEOUT_SECONDS = 0.5
WSL_CONF = Path("/etc/wsl.conf")
WINDOWS_HOSTS = Path("/mnt/c/Windows/System32/drivers/etc/hosts")
CA_BUNDLES = [
    Path("/etc/ssl/certs/ca-certificates.crt"),
    Path("/etc/pki/tls/certs/ca-bundle.crt"),
    Path("/etc/ssl/cert.pem"),
]


class Check(BaseModel):
    """One thing that was looked at."""

    name: str
    state: State
    detail: str
    fix: str | None = None


@dataclass(frozen=True)
class Context:
    """What every check can look at."""

    name: str
    registry: Registry
    settings: Settings
    profile: Profile
    platform: Platform
    # The command that installs what is missing.
    setup: str


def _platform(context: Context) -> Iterator[Check]:
    here = context.platform
    label = here.names[0] + (" on WSL" if here.wsl else "")
    if here.manager:
        yield Check(name="platform", state="ok", detail=label)
        return
    yield Check(
        name="platform",
        state="warning",
        detail=f"`{context.name} setup` doesn't support {label}",
        fix="Install the tools listed here yourself",
    )


def _tool_fix(context: Context, state: ToolState) -> str | None:
    if state.problem is None:
        return None
    if state.overridden:
        return state.overridden
    return context.setup if state.tool.version or state.tool.package else None


def _tools(context: Context) -> Iterator[Check]:
    states = tool_states(context.registry.machine, context.profile.tools)
    for state in states:
        yield Check(
            name=state.name,
            state="problem" if state.problem else "ok",
            detail=state.problem or state.version or "installed",
            fix=_tool_fix(context, state),
        )
    if hidden := [state.name for state in states if state.hidden]:
        yield Check(
            name="PATH",
            state="problem",
            detail=f"your shell doesn't use the {', '.join(hidden)} that mise installed",
            fix=MISE_ADVICE,
        )


def _docker(context: Context) -> Iterator[Check]:
    if not context.profile.docker:
        return
    done = probe(["docker", "info", "--format", "{{json .}}"])
    if done is None:
        yield Check(
            name="docker",
            state="problem",
            detail="not installed, or not answering",
            fix=context.setup,
        )
        return
    try:
        info = json.loads(done.stdout)
        memory = int(info.get("MemTotal") or 0) // BYTES_PER_GB
        errors = info.get("ServerErrors") or []
    except (ValueError, AttributeError, TypeError):
        memory, errors = 0, []
    if done.returncode or errors or not memory:
        reason = "; ".join(errors) or done.stderr.strip() or "it gave no answer"
        yield Check(
            name="docker",
            state="problem",
            detail=f"can't reach Docker: {reason}",
            fix="Start Docker. If you were just added to the docker group, "
            "log out and in again",
        )
        return
    wanted = context.registry.machine.docker_memory_gb
    low = memory < wanted
    yield Check(
        name="docker",
        state="warning" if low else "ok",
        detail=f"{memory} GB of memory" + (f", and {wanted} is better" if low else ""),
        fix="Give Docker more memory in its settings" if low else None,
    )
    compose = probe(["docker", "compose", "version", "--short"])
    if compose is None or compose.returncode:
        yield Check(
            name="docker compose",
            state="problem",
            detail="not installed",
            fix="Install Docker's compose plugin",
        )


def _is_local(host: str) -> bool:
    try:
        found = {info[4][0] for info in socket.getaddrinfo(host, None)}
    except OSError:
        return False
    return all(ipaddress.ip_address(address).is_loopback for address in found)


def _hosts(context: Context) -> Iterator[Check]:
    names = context.profile.hosts
    if not names:
        return
    fix = context.registry.machine.stack_setup
    if wrong := [name for name in names if not _is_local(name)]:
        detail = f"{', '.join(wrong)} should point at this machine"
        yield Check(name="hosts", state="problem", detail=detail, fix=fix)
    else:
        yield Check(name="hosts", state="ok", detail="local names point here")
    if not context.platform.wsl:
        return
    settings = configparser.ConfigParser(strict=False, interpolation=None)
    try:
        settings.read(WSL_CONF)
        kept = not settings.getboolean("network", "generateHosts", fallback=True)
    except (configparser.Error, ValueError):
        kept = False
    if not kept:
        yield Check(
            name="wsl.conf",
            state="problem",
            detail="WSL overwrites /etc/hosts each time it starts",
            fix=f"Set `generateHosts = false` under [network] in {WSL_CONF}",
        )
    try:
        text = WINDOWS_HOSTS.read_text("utf-8", errors="replace")
    except OSError:
        return
    lines = [line.partition("#")[0].split() for line in text.splitlines()]
    known = {name for words in lines for name in words[1:]}
    if absent := [name for name in names if name not in known]:
        yield Check(
            name="Windows hosts",
            state="warning",
            detail=f"a Windows browser can't find {', '.join(absent)}",
            fix="As a Windows administrator, copy the entries from /etc/hosts to "
            r"C:\Windows\System32\drivers\etc\hosts",
        )


def _is_trusted(certificate: Path, platform: Platform) -> bool:
    if platform.macos:
        done = probe(["security", "verify-cert", "-c", str(certificate)])
        return done is not None and done.returncode == 0
    body = "".join(certificate.read_text("utf-8").split())
    for bundle in CA_BUNDLES:
        try:
            if body in "".join(bundle.read_text("utf-8", errors="replace").split()):
                return True
        except OSError:
            continue
    return False


def _certificate(context: Context) -> Iterator[Check]:
    machine = context.registry.machine
    if machine.root_certificate is None or not context.profile.hosts:
        return
    path = Path(machine.root_certificate).expanduser()
    try:
        trusted = _is_trusted(path, context.platform)
        detail = "trusted" if trusted else f"this system doesn't trust {path}"
    except OSError:
        trusted, detail = False, f"{path} doesn't exist yet"
    yield Check(
        name="local certificate",
        state="ok" if trusted else "problem",
        detail=detail,
        fix=None if trusted else machine.stack_setup,
    )


def _repos(context: Context) -> Iterator[Check]:
    for repo in context.profile.repos:
        path = context.settings.checkout(repo)
        here = (path / ".git").exists()
        yield Check(
            name=repo,
            state="ok" if here else "problem",
            detail=f"{path}" if here else f"not checked out in {path}",
            fix=None if here else context.setup,
        )


def _logins(context: Context) -> Iterator[Check]:
    if "gh" in context.profile.tools:
        done = probe(["gh", "auth", "status"])
        if done is not None:
            good = done.returncode == 0
            yield Check(
                name="GitHub login",
                state="ok" if good else "warning",
                detail="logged in" if good else "not logged in, or can't reach GitHub",
                fix=None if good else "gh auth login",
            )
    for use in context.profile.credentials:
        spec = context.registry.credentials[use.name]
        role = use.role or spec.default_role
        label = f"{use.name} login"
        try:
            load_provider(spec.provider).expiry(
                request_for(
                    context.registry, use.name, use.environment, role, interactive=False
                )
            )
        except NotLoggedInError:
            yield Check(
                name=label,
                state="warning",
                detail=f"not logged in to {use.environment} as {role}",
                fix=f"{context.name} login {use.name} --env {use.environment} --role {role}",
            )
        except GerefaError as error:
            yield Check(name=label, state="problem", detail=str(error))
        else:
            detail = f"valid for {use.environment} as {role}"
            yield Check(name=label, state="ok", detail=detail)


def _kubeconfigs(context: Context) -> Iterator[Check]:
    spec = context.registry.clusters
    if spec is None or spec.replaces is None:
        return
    command = f"{context.name} cluster kubeconfig"
    for path, fix in (
        (Path(spec.kubeconfig).expanduser(), command),
        (Path.home() / ".kube" / "config", f"{command} --remove-old"),
    ):
        try:
            old = has_replaced(path, spec)
        except GerefaError as error:
            yield Check(name="kubeconfig", state="warning", detail=str(error))
            continue
        if old:
            yield Check(
                name="kubeconfig",
                state="warning",
                detail=f"{path} still uses {spec.replaces}",
                fix=fix,
            )


def _ports(context: Context) -> Iterator[Check]:
    for port, use in context.registry.machine.ports.items():
        try:
            socket.create_connection(
                ("localhost", port), CONNECT_TIMEOUT_SECONDS
            ).close()
        except OSError:
            continue
        yield Check(
            name=f"port {port}",
            state="warning",
            detail=f"something is using it, and {use} needs it free",
        )


CHECKS: list[Callable[[Context], Iterator[Check]]] = [
    _platform,
    _tools,
    _docker,
    _hosts,
    _certificate,
    _repos,
    _logins,
    _kubeconfigs,
    _ports,
]


def examine(context: Context) -> list[Check]:
    """Run every check, and return the results in a fixed order."""
    with ThreadPoolExecutor(len(CHECKS)) as pool:
        groups = pool.map(lambda check: list(check(context)), CHECKS)
        return [check for group in groups for check in group]


def add_commands(app: App, name: str, registry: Registry, settings: Settings) -> None:
    """Add `doctor`, if the registry has any profiles."""
    if not registry.profiles:
        return

    @app.command(name="doctor")
    def doctor(
        *,
        profile: list[str] | None = None,
        json_output: Annotated[bool, Parameter("--json", negative=())] = False,
    ) -> int:
        """Check that this machine is ready to work on. Changes nothing.

        :param profile: The kind of work to check for. Repeat it to combine several.
        """
        chosen = chosen_profile(name, registry, settings, profile)
        flags = "".join(f" --profile {p}" for p in profile or [])
        here, command = Platform.here(), f"{name} setup{flags}"
        context = Context(name, registry, settings, chosen, here, command)
        found = examine(context)
        if json_output:
            rows = [check.model_dump(mode="json") for check in found]
            print(json.dumps({"checks": rows}, indent=2))
        else:
            width = max(len(check.name) for check in found)
            for check in found:
                print(f"{check.state:<8} {check.name:<{width}}  {check.detail}")
                if check.fix:
                    print(f"{'':<8} {'':<{width}}  Fix: {check.fix}")
        problems = sum(check.state == "problem" for check in found)
        warnings = sum(check.state == "warning" for check in found)
        print(f"{name}: {problems} problems, {warnings} warnings", file=sys.stderr)
        return 1 if problems else 0
