"""Concourse logins, with a script in place of `fly` and a small web server."""

import subprocess
import threading
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from gerefa import concourse
from gerefa.concourse import ConcourseProvider
from gerefa.credentials import CredentialRequest
from gerefa.errors import GerefaError, NotLoggedInError

URL = "https://ci.example.com"
VALID = f"ops {URL} ops Wed, 02 Jan 2030 03:04:05 UTC"

# Its saved logins are in $HOME/targets, and each call is added to $HOME/calls.
FLY = """#!/bin/sh
echo "$*" >> "$HOME/calls"
case "$*" in
  --version) echo 8.0.0 ;;
  targets) cat "$HOME/targets" 2>/dev/null; exit 0 ;;
  *" status") if [ -f "$HOME/status" ]; then cat "$HOME/status" >&2; exit 1; fi ;;
  *" login "*) echo "open this address"; cp "$HOME/after-login" "$HOME/targets" ;;
  *" sync") if [ -f "$HOME/sync" ]; then . "$HOME/sync"; fi ;;
esac
"""


@pytest.fixture
def fly(home: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Install the script, and return the folder with its state."""
    monkeypatch.setenv("PATH", f"{home / 'bin'}:/usr/bin:/bin")
    (home / "bin").mkdir()
    (home / "bin" / "fly").write_text(FLY)
    (home / "bin" / "fly").chmod(0o755)
    (home / "after-login").write_text(VALID)
    return home


def request(url: str = URL, *, interactive: bool = False) -> CredentialRequest:
    return CredentialRequest(
        name="fly",
        environment="production",
        role="ops",
        interactive=interactive,
        settings={"target": "{role}", "hint": "Choose GitHub."},
        services={"concourse": {"url": url}},
    )


def test_a_saved_login_is_used(fly: Path) -> None:
    (fly / "targets").write_text(f"old {URL} main n/a: invalid token\n{VALID}\n")
    found = ConcourseProvider().get(request())
    assert found.variables == {"FLY_TARGET": "ops"}
    assert found.expires_at and found.expires_at.year == 2030
    assert "login" not in (fly / "calls").read_text()


@pytest.mark.parametrize(
    ("targets", "status"),
    [
        ("", None),
        (f"ops {URL} ops Wed, 02 Jan 2019 03:04:05 UTC", None),
        (VALID, "please login again.\n\ntoken validation failed: not authorized"),
        (VALID, "logged out"),
    ],
)
def test_a_missing_login(fly: Path, targets: str, status: str | None) -> None:
    (fly / "targets").write_text(targets)
    if status:
        (fly / "status").write_text(status)
    with pytest.raises(NotLoggedInError, match="not logged in") as caught:
        ConcourseProvider().get(request())
    assert caught.value.login == "login fly --role ops"
    (fly / "status").unlink(missing_ok=True)
    ConcourseProvider().get(request(interactive=True))


def test_a_login_keeps_stdout_clean(fly: Path, capfd) -> None:
    asked = replace(request(interactive=True), explicit=True)
    ConcourseProvider().get(asked)
    out, err = capfd.readouterr()
    assert out == ""
    assert "Choose GitHub." in err
    assert "open this address" in err
    calls = (fly / "calls").read_text()
    assert f"-t ops login -c {URL} -n ops --open-browser" in calls
    assert "-t ops sync" in calls


def test_a_login_for_another_command_updates_fly(fly: Path) -> None:
    ConcourseProvider().get(request(interactive=True))
    assert "-t ops sync" in (fly / "calls").read_text()
    (fly / "calls").unlink()
    # With a login already there, a command doesn't wait for a version check.
    ConcourseProvider().get(request(interactive=True))
    assert "sync" not in (fly / "calls").read_text()


def test_login_does_not_replace_another_program(fly: Path) -> None:
    (fly / "bin" / "fly").unlink()
    other = fly / ".local/bin/fly"
    other.parent.mkdir(parents=True)
    other.write_text("#!/bin/sh\necho fly v0.3.1\n")
    other.chmod(0o755)
    before = other.read_text()
    with pytest.raises(GerefaError, match="Move it away"):
        ConcourseProvider().get(request(interactive=True))
    assert other.read_text() == before


def test_an_odd_line_from_fly_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    lines = "warning:\n\nops https://ci.example.com ops Fri, 01 Jan 2100 00:00:00 UTC\n"
    done = subprocess.CompletedProcess([], 0, lines, "")
    monkeypatch.setattr(concourse, "_run", lambda *_: done)
    assert list(concourse._targets("fly")) == ["ops"]


def test_an_unreachable_server_is_not_a_missing_login(fly: Path) -> None:
    (fly / "targets").write_text(VALID)
    (fly / "status").write_text("please login again.\n\ndial tcp: no such host")
    with pytest.raises(GerefaError, match="no such host") as caught:
        ConcourseProvider().get(request(interactive=True))
    assert not isinstance(caught.value, NotLoggedInError)


@pytest.mark.parametrize(
    "line", ["ops https://other.example.com ops n/a", f"ops {URL} main n/a"]
)
def test_someone_elses_target_is_not_replaced(fly: Path, line: str) -> None:
    (fly / "targets").write_text(line)
    with pytest.raises(GerefaError, match="fly -t ops delete-target"):
        ConcourseProvider().get(request(interactive=True))
    assert "login" not in (fly / "calls").read_text()


@pytest.fixture
def server() -> Iterator[Callable[[bytes], str]]:
    """Serve these bytes as the fly download, and record the address asked for."""
    running: list[ThreadingHTTPServer] = []

    def serve(content: bytes) -> str:
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(
                    200 if self.path.startswith("/api/v1/cli?arch=") else 404
                )
                self.end_headers()
                self.wfile.write(content)

            def log_message(self, format: str, *args: object) -> None: ...

        started = ThreadingHTTPServer(("localhost", 0), Handler)
        running.append(started)
        threading.Thread(
            target=started.serve_forever, args=(0.02,), daemon=True
        ).start()
        return f"http://localhost:{started.server_port}"

    yield serve
    for started in running:
        started.shutdown()
        started.server_close()


def test_login_installs_fly(fly: Path, server: Callable[[bytes], str]) -> None:
    (fly / "bin" / "fly").unlink()
    url = server(FLY.encode())
    (fly / "after-login").write_text(VALID.replace(URL, url))
    with pytest.raises(NotLoggedInError, match="fly isn't installed"):
        ConcourseProvider().expiry(request(url))
    ConcourseProvider().get(request(url, interactive=True))
    assert (fly / ".local/bin/fly").read_text() == FLY


def test_a_bad_download_is_not_installed(
    fly: Path, server: Callable[[bytes], str]
) -> None:
    (fly / "bin" / "fly").unlink()
    with pytest.raises(GerefaError):
        ConcourseProvider().get(request(server(b"\x00not a program"), interactive=True))
    assert list((fly / ".local/bin").iterdir()) == []


@pytest.mark.parametrize("sync", ["echo denied >&2; exit 1", "exec sleep 5"])
def test_a_failed_update_does_not_fail_the_login(
    fly: Path, monkeypatch: pytest.MonkeyPatch, capfd, sync: str
) -> None:
    monkeypatch.setattr(concourse, "DOWNLOAD_TIMEOUT_SECONDS", 0.5)
    (fly / "targets").write_text(VALID)
    (fly / "sync").write_text(sync)
    ConcourseProvider().get(replace(request(), explicit=True))
    assert "Couldn't update fly" in capfd.readouterr().err


def test_two_logins_at_once_open_one_browser(fly: Path) -> None:
    with ThreadPoolExecutor(2) as pool:
        list(
            pool.map(lambda _: ConcourseProvider().get(request(interactive=True)), "ab")
        )
    assert (fly / "calls").read_text().count(" login ") == 1


def test_fly_io_is_not_concourse(fly: Path) -> None:
    (fly / "bin" / "fly").write_text("#!/bin/sh\necho fly v0.3.1 linux/amd64\n")
    with pytest.raises(NotLoggedInError, match="fly isn't installed"):
        ConcourseProvider().get(request())
