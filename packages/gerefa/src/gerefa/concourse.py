"""Concourse logins, which its command line `fly` keeps in `~/.flyrc`."""

import platform
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from http.client import HTTPException
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen

from gerefa.cache import cache_folder, lock
from gerefa.credentials import Credential, CredentialRequest, setting, url_of
from gerefa.errors import GerefaError, NotLoggedInError

FLY_TIMEOUT_SECONDS = 20
# fly is about 100 MB.
DOWNLOAD_TIMEOUT_SECONDS = 300
EXPIRY_FORMAT = "%a, %d %b %Y %H:%M:%S %Z"
# What `fly status` prints for a login that is missing or that Concourse refuses.
LOGGED_OUT = ("not authorized", "logged out", "unknown target")


@dataclass(frozen=True)
class _Target:
    url: str
    team: str
    # None if fly can't tell.
    expires_at: datetime | None


class ConcourseProvider:
    """Log in to a Concourse team with `fly`.

    The role is the team. The `target` setting is the name fly saves the login
    under, in which `{role}` stands for the team. `service` names the registry
    service that has Concourse's `url`. `hint` is shown before the browser opens.
    """

    def get(self, request: CredentialRequest) -> Credential:
        """Use fly's saved login, or log in if someone is there to do it."""
        name = _target_name(request)
        check_version = request.explicit
        try:
            expires_at = self.expiry(request)
        except NotLoggedInError:
            if not request.interactive:
                raise
            with lock(cache_folder("gerefa") / "fly-login.lock"):
                try:
                    expires_at = self.expiry(request)
                except NotLoggedInError:
                    _log_in(name, request)
                    check_version = True
                    expires_at = self.expiry(request)
        if check_version:
            _match_server(name, url_of(request, "concourse"))
        return Credential({"FLY_TARGET": name}, expires_at)

    def expiry(self, request: CredentialRequest) -> datetime | None:
        """Return when fly's saved login ends, after checking that it works."""
        name, url = _target_name(request), url_of(request, "concourse")
        login = f"login {request.name} --role {request.role}"
        fly = _find_fly()
        if fly is None:
            msg = "fly isn't installed, and logging in installs it"
            raise NotLoggedInError(msg, login)
        found = _targets(fly).get(name)
        msg = f"not logged in to {url} as {request.role}"
        if found is None:
            raise NotLoggedInError(msg, login)
        if (found.url, found.team) != (url, request.role):
            # A login would replace it, and commands would use the wrong server.
            msg = (
                f"fly's target {name!r} is for {found.team} on {found.url}. "
                f"Remove it with `fly -t {name} delete-target`, then log in"
            )
            raise GerefaError(msg)
        if found.expires_at and found.expires_at <= datetime.now(UTC):
            raise NotLoggedInError(msg, login)
        status = _run(fly, "-t", name, "status")
        if status.returncode == 0:
            return found.expires_at
        said = f"{status.stdout}\n{status.stderr}".strip()
        if any(text in said for text in LOGGED_OUT):
            raise NotLoggedInError(msg, login)
        msg = f"can't check the login to {url}: {' '.join(said.split())}"
        raise GerefaError(msg)


def _target_name(request: CredentialRequest) -> str:
    return setting(request, "target").replace("{role}", request.role)


def _installed_path() -> Path:
    """Return where a download goes: the folder uv puts its commands in too."""
    return Path.home() / ".local" / "bin" / "fly"


def _find_fly() -> str | None:
    """Return Concourse's fly. Fly.io has a command with the same name."""
    for found in (shutil.which("fly"), str(_installed_path())):
        if found is None or not Path(found).is_file():
            continue
        # Concourse's prints nothing but the version.
        if re.fullmatch(r"\d+(\.\d+)+\S*", _run(found, "--version").stdout.strip()):
            return found
    return None


def _run(
    fly: str, *args: str, timeout: int = FLY_TIMEOUT_SECONDS
) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            [fly, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        msg = f"can't run fly: {error}"
        raise GerefaError(msg) from error


def _targets(fly: str) -> dict[str, _Target]:
    """Read fly's saved logins. Each line has a name, address, team and expiry."""
    found: dict[str, _Target] = {}
    listed = _run(fly, "targets")
    if listed.returncode:
        msg = f"`fly targets` failed: {listed.stderr.strip()}"
        raise GerefaError(msg)
    for line in listed.stdout.splitlines():
        parts = line.split()
        # Skip a line without a name, address and team, e.g. a warning.
        if len(parts) < 3:
            continue
        name, url, team, *expiry = parts
        try:
            expires_at = datetime.strptime(" ".join(expiry), EXPIRY_FORMAT)
        except ValueError:
            found[name] = _Target(url.rstrip("/"), team, None)
        else:
            found[name] = _Target(url.rstrip("/"), team, expires_at.replace(tzinfo=UTC))
    return found


def _log_in(name: str, request: CredentialRequest) -> None:
    url = url_of(request, "concourse")
    fly = _find_fly() or _download(url)
    if "hint" in request.settings:
        print(request.settings["hint"], file=sys.stderr)
    login = ["login", "-c", url, "-n", request.role, "--open-browser"]
    # fly writes to stdout, which belongs to the command that needs the login.
    done = subprocess.run([fly, "-t", name, *login], stdout=sys.stderr, check=False)
    if done.returncode:
        msg = f"fly couldn't log in to {url} as {request.role}"
        raise GerefaError(msg)


def _match_server(name: str, url: str) -> None:
    """Update fly to the server's version. fly refuses most requests otherwise."""
    fly = _find_fly()
    if fly is None:
        return
    try:
        synced = _run(fly, "-t", name, "sync", timeout=DOWNLOAD_TIMEOUT_SECONDS)
        reason = " ".join(f"{synced.stdout} {synced.stderr}".split())
        failed = synced.returncode != 0
    except GerefaError as error:
        reason, failed = str(error), True
    if failed:
        print(f"Couldn't update fly to match {url}: {reason}", file=sys.stderr)


def _download(url: str) -> str:
    """Install the fly that matches this server."""
    machine = platform.machine().lower()
    query = {
        "arch": "arm64" if machine in {"arm64", "aarch64"} else "amd64",
        "platform": "darwin" if sys.platform == "darwin" else "linux",
    }
    path = _installed_path()
    if path.exists() or path.is_symlink():
        msg = f"{path} isn't a working Concourse fly. Move it away, then log in"
        raise GerefaError(msg)
    print(f"Installing fly from {url} to {path}", file=sys.stderr)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=path.parent) as folder:
            fresh = Path(folder) / "fly"
            with (
                urlopen(
                    f"{url}/api/v1/cli?{urlencode(query)}",
                    timeout=DOWNLOAD_TIMEOUT_SECONDS,
                ) as reply,
                fresh.open("wb") as file,
            ):
                shutil.copyfileobj(reply, file)
            fresh.chmod(0o755)
            if _run(str(fresh), "--version").returncode:
                msg = f"{url} sent a fly that doesn't run here"
                raise GerefaError(msg)
            fresh.replace(path)
    except (OSError, HTTPException) as error:
        msg = f"can't install fly from {url}: {error}"
        raise GerefaError(msg) from error
    if shutil.which("fly") != str(path):
        print(f"Put {path.parent} first in your PATH to run it.", file=sys.stderr)
    return str(path)
