"""Work that a credential does while a command runs, in a process of its own.

The command replaces `gerefa`, so its signals, exit code and open files are exactly its
own. This process watches for the command to end, however it ends.
"""

import contextlib
import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Sequence
from contextlib import ExitStack
from dataclasses import asdict, dataclass

from gerefa.credentials import CredentialRequest, WorksBeside, load_provider
from gerefa.errors import GerefaError

POLL_SECONDS = 0.1
START = "from gerefa.beside import main; main()"


@dataclass(frozen=True)
class Work:
    """One credential's work, and the suffix its variables get."""

    provider: str
    suffix: str
    request: CredentialRequest


def start(works: Sequence[Work]) -> dict[str, str]:
    """Start the work for this process, and return the variables it gives.

    It ends when this process does, whatever program that is running by then.
    """
    # Everyone on this machine can read a command line. A request holds no secrets.
    message = json.dumps([os.getpid(), [asdict(work) for work in works]])
    process = subprocess.Popen(
        [sys.executable, "-P", "-c", START, message], stdout=subprocess.PIPE
    )
    # The other end closes as soon as it has answered.
    text = process.stdout.read() if process.stdout else b""
    if not text:
        msg = "the credentials' work beside the command stopped before it was ready"
        raise GerefaError(msg)
    reply = json.loads(text)
    if "error" in reply:
        raise GerefaError(reply["error"])
    found: dict[str, str] = reply["variables"]
    return found


def main() -> None:
    """Do the work until the process that asked for it is gone."""
    # So that everything below is closed. `nohup` ignores SIGHUP, which has to stay so.
    for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
        if signal.getsignal(number) is not signal.SIG_IGN:
            signal.signal(number, lambda number, _: sys.exit(128 + number))
    parent, works = json.loads(sys.argv[1])
    variables: dict[str, str] = {}
    try:
        with ExitStack() as stack:
            for work in works:
                provider = load_provider(work["provider"])
                if not isinstance(provider, WorksBeside):
                    msg = f"{work['provider']} has no work to do beside a command"
                    raise GerefaError(msg)
                request = CredentialRequest(**work["request"])
                found = stack.enter_context(provider.beside(request))
                variables |= {f"{k}{work['suffix']}": v for k, v in found.items()}
            # Ctrl-C and a closed terminal are for the command, which may still need
            # this while it cleans up. Until here, they stop this process too.
            os.setsid()
            _answer({"variables": variables})
            while os.getppid() == parent:
                time.sleep(POLL_SECONDS)
    except GerefaError as error:
        _answer({"error": str(error)})
    except KeyboardInterrupt:
        sys.exit(128 + signal.SIGINT)


def _answer(reply: dict[str, object]) -> None:
    """Send the reply, and let go of the command's input and output."""
    # If nobody reads it, the command never started, and `main` sees that too.
    with contextlib.suppress(BrokenPipeError):
        os.write(1, json.dumps(reply).encode())
    nothing = os.open(os.devnull, os.O_RDWR)
    os.dup2(nothing, 0)
    os.dup2(nothing, 1)
    os.close(nothing)
