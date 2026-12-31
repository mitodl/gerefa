"""Tunnels, through a fake kubectl that forwards nothing."""

import os
import socket
import sys
import time
from pathlib import Path

import pytest

from gerefa import tunnel
from gerefa.errors import GerefaError
from gerefa.tunnel import Target, free_port, open_tunnel, reachable

KUBECTL = """#!{python}
import os, sys, time
mode = os.environ.get("KUBECTL_MODE", "")
with open(os.environ["KUBECTL_LOG"], "a") as log:
    print(os.getpid(), *sys.argv[1:], file=log)
if "/version" in sys.argv:
    sys.exit(mode == "no-context")
port = sys.argv[-1].split(":")[0]
if mode == "refused":
    print("error: forbidden", file=sys.stderr)
    sys.exit(1)
times = open(os.environ["KUBECTL_LOG"]).read().count("port-forward")
if mode == "drops" and 1 < times < 5:
    sys.exit("error: not logged in")
if mode != "silent":
    print(f"Forwarding from 127.0.0.1:{{port}} -> 9030", flush=True)
if mode == "drops" and times == 1:
    sys.exit("error: lost connection to pod")
time.sleep(60)
"""


@pytest.fixture
def log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    folder = tmp_path / "bin"
    folder.mkdir()
    program = folder / "kubectl"
    program.write_text(KUBECTL.format(python=sys.executable))
    program.chmod(0o755)
    monkeypatch.setenv("PATH", f"{folder}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("KUBECTL_LOG", str(tmp_path / "log"))
    return tmp_path / "log"


@pytest.fixture
def target() -> Target:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    return Target("data-qa", "starrocks", "fe", 9030, port)


def alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def test_the_tunnel_closes_with_the_command(log, target, capsys) -> None:
    with open_tunnel(target, interactive=False) as port:
        assert port == target.local_port
        login, forward = log.read_text().splitlines()
        pid, _, arguments = forward.partition(" ")
        assert alive(int(pid))
        # Ctrl-C goes to our group, and has to miss it.
        assert os.getpgid(int(pid)) != os.getpgid(0)
    assert "--context data-qa get --raw /version" in login
    assert arguments == (
        "--context data-qa --namespace starrocks port-forward --address 127.0.0.1 "
        f"service/fe {port}:9030"
    )
    assert not alive(int(pid))
    # Closing it on purpose isn't news.
    assert capsys.readouterr().err == ""


def test_our_kubeconfig_is_used_once_it_exists(target, tmp_path: Path) -> None:
    path = tmp_path / "eks.yaml"
    mine = Target("c", "n", "s", 1, 2, kubeconfig=str(path))
    assert "--kubeconfig" not in mine.kubectl()
    path.touch()
    assert mine.kubectl()[-2:] == ["--kubeconfig", str(path)]


@pytest.mark.parametrize(
    ("mode", "message"),
    [
        ("no-context", "cluster kubeconfig"),
        ("refused", "error: forbidden"),
        ("silent", "no tunnel to fe"),
    ],
)
def test_a_tunnel_that_does_not_open(log, target, monkeypatch, mode, message) -> None:
    monkeypatch.setenv("KUBECTL_MODE", mode)
    monkeypatch.setattr(tunnel, "READY_TIMEOUT_SECONDS", 1)
    with (
        pytest.raises(GerefaError, match=message),
        open_tunnel(target, interactive=False),
    ):
        pass
    assert not any(alive(int(x.split()[0])) for x in log.read_text().splitlines())


def test_a_lost_tunnel_is_opened_again(log, target, capsys, monkeypatch) -> None:
    monkeypatch.setenv("KUBECTL_MODE", "drops")
    monkeypatch.setattr(tunnel, "RETRY_SECONDS", 0.01)
    with open_tunnel(target, interactive=False) as port:
        deadline = time.monotonic() + 5
        while log.read_text().count("port-forward") < 5:
            assert time.monotonic() < deadline
            time.sleep(0.01)
    first, *_, second = (x.split() for x in log.read_text().splitlines()[1:])
    assert first[1:] == second[1:]
    assert second[-1] == f"{port}:9030"
    assert not alive(int(second[0]))
    # Why it dropped and why it stayed down, but not every attempt.
    said = capsys.readouterr().err
    assert (said.count("lost connection"), said.count("not logged in")) == (1, 1)


def test_a_taken_port_is_passed_over(target) -> None:
    with socket.socket() as other:
        other.bind(("127.0.0.1", target.local_port))
        other.listen()
        assert reachable("127.0.0.1", target.local_port)
        assert free_port(target.local_port) != target.local_port
    assert not reachable("127.0.0.1", target.local_port)
