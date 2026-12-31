"""Reach a service inside a Kubernetes cluster, with `kubectl port-forward`."""

import contextlib
import os
import socket
import subprocess
import sys
import threading
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from gerefa.errors import GerefaError

ADDRESS = "127.0.0.1"
CONNECT_TIMEOUT_SECONDS = 2
READY_TIMEOUT_SECONDS = 15
STOP_TIMEOUT_SECONDS = 5
RETRY_SECONDS = 2
REPORTED_FAILURES = 2


@dataclass(frozen=True)
class Target:
    """A Kubernetes service, and how kubectl finds its cluster."""

    context: str
    namespace: str
    service: str
    port: int
    # Give each cluster its own. If two shared one, a command whose tunnel dropped
    # could reach the other's.
    local_port: int
    kubeconfig: str | None = None

    def kubectl(self, *arguments: str) -> list[str]:
        argv = ["kubectl", "--context", self.context]
        # Without the file, kubectl's own settings may still have the context.
        if self.kubeconfig and (path := Path(self.kubeconfig).expanduser()).exists():
            argv += ["--kubeconfig", str(path)]
        return [*argv, *arguments]


def reachable(host: str, port: int) -> bool:
    """Check whether this machine can connect to a service directly."""
    try:
        # Only the first address, because a load balancer has several and a blocked
        # one uses up the whole timeout.
        family, kind, protocol, _, address = socket.getaddrinfo(
            host, port, type=socket.SOCK_STREAM
        )[0]
        with socket.socket(family, kind, protocol) as probe:
            probe.settimeout(CONNECT_TIMEOUT_SECONDS)
            probe.connect(address)
    except OSError:
        return False
    return True


def free_port(preferred: int) -> int:
    """Return the preferred port, or any free one if something else has it."""
    for port in (preferred, 0):
        with socket.socket() as probe:
            # As kubectl does. A port that was in use a moment ago isn't taken.
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind((ADDRESS, port))
            except OSError:
                continue
            return int(probe.getsockname()[1])
    msg = "there is no free port on this machine"
    raise GerefaError(msg)


@contextlib.contextmanager
def open_tunnel(target: Target, *, interactive: bool) -> Iterator[int]:
    """Hold a tunnel open, and give its port on this machine."""
    _log_in(target, interactive)
    tunnel = _Tunnel(target, free_port(target.local_port))
    try:
        tunnel.open()
        yield tunnel.port
    finally:
        tunnel.close()


class _Tunnel:
    """kubectl, started again on the same port whenever it stops.

    It stops when the pod it is connected to does, which a long command survives.
    """

    def __init__(self, target: Target, port: int) -> None:
        self.port = port
        self._target = target
        self._process: subprocess.Popen[str] | None = None
        self._starting = threading.Lock()
        self._closing = threading.Event()
        self._settled = threading.Event()
        self._ready = False
        self._recent: deque[str] = deque(maxlen=20)

    def open(self) -> None:
        """Wait for kubectl to say that it has the port.

        Something that answers there proves nothing: it may be another session's
        tunnel, to another cluster.
        """
        threading.Thread(target=self._keep_open, daemon=True).start()
        name = self._target.service
        if not self._settled.wait(READY_TIMEOUT_SECONDS):
            msg = f"no tunnel to {name} after {READY_TIMEOUT_SECONDS} seconds"
            raise GerefaError(msg)
        if not self._ready:
            msg = f"can't open a tunnel to {name}: {' '.join(self._recent)}"
            raise GerefaError(msg)

    def close(self) -> None:
        self._closing.set()
        with self._starting:
            process = self._process
        if process is None:
            return
        process.terminate()
        try:
            process.wait(STOP_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

    def _start(self) -> subprocess.Popen[str] | None:
        with self._starting:
            if self._closing.is_set():
                return None
            self._process = subprocess.Popen(
                self._target.kubectl(
                    "--namespace",
                    self._target.namespace,
                    "port-forward",
                    "--address",
                    ADDRESS,
                    f"service/{self._target.service}",
                    f"{self.port}:{self._target.port}",
                ),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                errors="replace",
                # Ctrl-C must not close it while the command is still cleaning up.
                start_new_session=True,
            )
            return self._process

    def _keep_open(self) -> None:
        failures = 0
        while process := self._start():
            # kubectl prints a line for every connection, and stops when nobody reads.
            for line in process.stdout or ():
                self._recent.append(line.strip())
                if line.startswith(f"Forwarding from {ADDRESS}:{self.port} "):
                    self._ready = True
                    self._settled.set()
                    failures = 0
            process.wait()
            self._settled.set()
            if not self._ready or self._closing.is_set():
                return
            failures += 1
            # Why it closed, and why it couldn't be opened again. More would repeat.
            if failures <= REPORTED_FAILURES:
                print(
                    f"The tunnel to {self._target.service} is closed. "
                    f"Opening it again: {self._recent[-1]}",
                    file=sys.stderr,
                )
            self._closing.wait(RETRY_SECONDS)


def _log_in(target: Target, interactive: bool) -> None:
    """Make kubectl log in now, while it can still ask someone to."""
    try:
        done = subprocess.run(
            target.kubectl("get", "--raw", "/version"),
            stdin=None if interactive else subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            check=False,
            # kubectl may be a mise shim, which would download a missing version.
            env={**os.environ, "MISE_AUTO_INSTALL": "false"},
        )
    except FileNotFoundError as error:
        msg = "can't run kubectl. Is it installed?"
        raise GerefaError(msg) from error
    if done.returncode:
        msg = (
            f"kubectl can't reach the cluster {target.context}. If it has no context "
            "of that name, run `cluster kubeconfig`"
        )
        raise GerefaError(msg)
