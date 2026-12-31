"""Work beside a command, with an installed provider and real processes."""

import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

PROVIDER = """
import contextlib, os, sys, time
from pathlib import Path
from gerefa.errors import GerefaError

class Provider:
    @contextlib.contextmanager
    def beside(self, request):
        if request.role == "broken":
            raise GerefaError("no tunnel today")
        log = Path(os.environ["LOG"])
        log.write_text(f"open {os.getpid()}")
        try:
            if request.role == "slow":
                time.sleep(30)
            if request.role == "slower":
                time.sleep(0.5)
            yield {"HOST": "tunnel"}
        finally:
            log.write_text("closed")
"""

# In a process of its own, because `execute` replaces it.
COMMAND = """
import os, signal, sys
from gerefa.beside import Work
from gerefa.credentials import CredentialRequest
from gerefa.dispatch import Invocation, execute
from gerefa.errors import GerefaError

# A shell makes a background job ignore these, and the tests may be one.
signal.signal(signal.SIGINT, signal.default_int_handler)
signal.signal(signal.SIGQUIT, signal.SIG_DFL)
work = Work("near", "_TO", CredentialRequest("db", "qa", sys.argv[2], False))
try:
    execute(Invocation([sys.executable, "-c", sys.argv[1]], dict(os.environ), works=(work,)), "demo")
except GerefaError as error:
    sys.exit(str(error))
"""


@pytest.fixture
def log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    info = tmp_path / "near-0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text("Metadata-Version: 2.1\nName: near\nVersion: 0\n")
    (info / "entry_points.txt").write_text(
        "[gerefa.credential_providers]\nnear = near:Provider\n"
    )
    (tmp_path / "near.py").write_text(PROVIDER)
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))
    monkeypatch.setenv("LOG", str(tmp_path / "log"))
    return tmp_path / "log"


def begin(child: str, role: str = "r", **options: object) -> subprocess.Popen[str]:
    return subprocess.Popen(
        [sys.executable, "-c", COMMAND, child, role],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        **options,
    )


def wait_for(log: Path, text: str) -> None:
    deadline = time.monotonic() + 10
    while not (log.exists() and log.read_text().startswith(text)):
        assert time.monotonic() < deadline
        time.sleep(0.01)


def test_the_command_is_the_same_process(log) -> None:
    process = begin(
        "import os, sys; print(os.getpid(), os.environ['HOST_TO'],"
        "open(os.environ['LOG']).read()[:4]); sys.exit(7)"
    )
    out, err = process.communicate(timeout=10)
    assert (out, err) == (f"{process.pid} tunnel open\n", "")
    assert process.returncode == 7
    wait_for(log, "closed")


@pytest.mark.parametrize(
    "number", [signal.SIGTERM, signal.SIGQUIT, signal.SIGKILL, signal.SIGINT]
)
def test_the_work_ends_however_the_command_does(log, number) -> None:
    process = begin(
        "import signal, time; signal.signal(2, signal.SIG_DFL);"
        "print('ready', flush=True); time.sleep(30)",
        start_new_session=True,
    )
    assert process.stdout
    assert process.stdout.readline() == "ready\n"
    # As a terminal does it, to everything the command started.
    os.killpg(process.pid, number)
    process.communicate(timeout=10)
    assert process.returncode == -number
    wait_for(log, "closed")


def test_the_work_outlives_ctrl_c_if_the_command_does(log) -> None:
    process = begin(
        "import signal, time; signal.signal(2, lambda *_: None);"
        "print('ready', flush=True); time.sleep(0.5);"
        "import os; print(open(os.environ['LOG']).read()[:4])",
        start_new_session=True,
    )
    assert process.stdout
    assert process.stdout.readline() == "ready\n"
    os.killpg(process.pid, signal.SIGINT)
    assert process.communicate(timeout=10)[0] == "open\n"
    wait_for(log, "closed")


def test_a_failure_stops_the_command(log) -> None:
    out, err = begin("print('ran')", "broken").communicate(timeout=10)
    assert (out, err) == ("", "no tunnel today\n")


@pytest.mark.parametrize("number", [signal.SIGINT, signal.SIGHUP, signal.SIGQUIT])
def test_a_signal_while_it_starts_closes_it(log, number) -> None:
    process = begin("print('ran')", "slow", start_new_session=True)
    wait_for(log, "open")
    os.killpg(process.pid, number)
    assert process.communicate(timeout=10)[0] == ""
    wait_for(log, "closed")


def test_the_work_ends_if_its_command_is_gone_before_it_starts(log) -> None:
    process = begin("print('ran')", "slower", start_new_session=True)
    wait_for(log, "open")
    process.kill()
    process.communicate(timeout=10)
    wait_for(log, "closed")
