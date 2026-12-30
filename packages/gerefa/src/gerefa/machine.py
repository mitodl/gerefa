"""What this machine is, and which tools it has."""

import json
import os
import platform
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Self

from gerefa.config import Settings, config_path
from gerefa.errors import UsageError
from gerefa.registry import Machine, Profile, Registry, Tool, version_parts

VERSION = re.compile(r"\d+(?:\.\d+)+")
OS_RELEASE = Path("/etc/os-release")
PROBE_TIMEOUT_SECONDS = 20


@dataclass(frozen=True)
class Platform:
    """An operating system, by the name the registry's package lists use."""

    # The distribution, then what it is based on, e.g. ("ubuntu", "debian").
    names: tuple[str, ...]
    wsl: bool = False

    @property
    def macos(self) -> bool:
        """Whether this is a Mac, of either kind."""
        return self.names[0].startswith("macos")

    @property
    def manager(self) -> str | None:
        """The package manager that setup can use here."""
        for name, manager in {
            "macos": "brew",
            "debian": "apt",
            "arch": "pacman",
        }.items():
            if name in self.names:
                return manager
        return None

    @classmethod
    def here(cls) -> Self:
        """Look at the machine this runs on."""
        if platform.system() == "Darwin":
            # Homebrew is somewhere else on Intel, and nobody tests there.
            arm = platform.machine() == "arm64"
            return cls(("macos",) if arm else ("macos-intel",))
        try:
            text = OS_RELEASE.read_text("utf-8")
        except OSError:
            return cls((platform.system().lower(),))
        fields = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
        found = f"{fields.get('ID', 'linux')} {fields.get('ID_LIKE', '')}"
        names = found.replace('"', "").split()
        # First, so a list can be for one release, e.g. `debian-12`.
        if release := fields.get("VERSION_ID", "").strip('"'):
            names.insert(0, f"{names[0]}-{release}")
        return cls(
            tuple(names),
            wsl="microsoft" in platform.release().lower(),
        )


@dataclass(frozen=True)
class ToolState:
    """Whether one tool is here and new enough."""

    name: str
    tool: Tool
    path: str | None
    version: str | None
    # mise has a good one, but this shell finds an older one or none.
    hidden: bool = False
    # Why installing a good one with mise wouldn't help, and what would.
    overridden: str | None = None

    @property
    def problem(self) -> str | None:
        """Return why the tool can't be used, or None."""
        if self.path is None:
            return "not installed"
        if self.tool.minimum is None:
            return None
        if self.version is None:
            return f"can't tell its version. It needs {self.tool.minimum} or newer"
        if version_parts(self.version) < version_parts(self.tool.minimum):
            return f"{self.version} is too old. It needs {self.tool.minimum} or newer"
        return None


def shims() -> Path:
    """Return the folder where mise puts the tools it installs."""
    data = os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share"
    return Path(os.environ.get("MISE_DATA_DIR") or Path(data) / "mise") / "shims"


def search_path() -> str:
    """Return PATH with mise's tools last, for a shell that hasn't loaded them."""
    return os.pathsep.join([os.environ.get("PATH", os.defpath), str(shims())])


MISE_ADVICE = (
    "Add `mise activate` to your shell's startup file, and open a new terminal: "
    "https://mise.jdx.dev/getting-started.html"
)


def probe(argv: list[str]) -> subprocess.CompletedProcess[str] | None:
    """Run a program that only reports something. None means it couldn't."""
    program = shutil.which(argv[0], path=search_path())
    if program is None:
        return None
    try:
        return subprocess.run(
            [program, *argv[1:]],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=PROBE_TIMEOUT_SECONDS,
            # A project's mise or Node settings in this folder could change the answer.
            cwd=Path.home(),
            # Otherwise a mise shim downloads a version that is missing.
            env={**os.environ, "MISE_AUTO_INSTALL": "false"},
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def _find(name: str, tool: Tool, path: str) -> ToolState:
    program = shutil.which(name, path=path)
    if program is None:
        return ToolState(name, tool, None, None)
    done = probe([program, *tool.version_args])
    found = VERSION.search(done.stdout) if done and done.returncode == 0 else None
    if found is None and Path(program).parent == shims():
        # mise keeps a shim for a tool whose chosen version isn't installed.
        return ToolState(name, tool, None, None)
    return ToolState(name, tool, program, found.group() if found else None)


def _override(tool: str, version: str | None) -> str | None:
    """Say which of a person's own mise files wins over the version we install."""
    done = probe(["mise", "ls", "--current", "--json", tool]) if version else None
    if done is None or done.returncode:
        return None
    for row in json.loads(done.stdout):
        source = Path((row.get("source") or {}).get("path") or "conf.d/")
        # A file in conf.d, such as ours, comes after any other.
        if "conf.d" not in (source.name, source.parent.name) and (
            row["version"] != version
        ):
            return (
                f"{source} chooses {row['version']}. "
                f"Run `mise use --global {tool}@{version}`"
            )
    return None


def _look_up(name: str, tool: Tool) -> ToolState:
    here = _find(name, tool, os.environ.get("PATH", os.defpath))
    if here.problem is None:
        return here
    installed = _find(name, tool, str(shims()))
    if installed.path and installed.problem is None:
        return replace(installed, hidden=True)
    return replace(here, overridden=_override(tool.mise or name, tool.version))


def tool_states(machine: Machine, names: list[str]) -> list[ToolState]:
    """Check several tools at once."""
    with ThreadPoolExecutor() as pool:
        return list(pool.map(lambda name: _look_up(name, machine.tools[name]), names))


def docker_failure() -> str | None:
    """Return why this person can't use Docker now, or None."""
    done = probe(["docker", "info", "--format", "{{.ServerVersion}}"])
    if done and done.returncode == 0 and done.stdout.strip():
        return None
    return (done.stderr if done else "") or "it doesn't answer"


COMPOSE_ADVICE = (
    "Install Docker's Compose plugin: https://docs.docker.com/compose/install/"
)


def has_compose() -> bool:
    """Whether Docker has its Compose plugin."""
    done = probe(["docker", "compose", "version", "--short"])
    return done is not None and done.returncode == 0


def chosen_profile(
    name: str, registry: Registry, settings: Settings, asked: list[str] | None
) -> Profile:
    """Combine the profiles from the command line, or else from the config file."""
    known = registry.profiles
    names = asked or settings.profiles
    choices = ", ".join(known)
    if not names:
        path = config_path(name, os.environ)
        msg = f"--profile is required: {choices}. Or set `profiles` in {path}"
        raise UsageError(msg)
    if unknown := [n for n in names if n not in known]:
        msg = f"there is no profile {unknown[0]!r}. Choose from: {choices}"
        raise UsageError(msg)
    return Profile.combine([known[n] for n in names])
