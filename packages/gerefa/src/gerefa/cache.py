"""Private files that hold credentials, shared between processes."""

import contextlib
import fcntl
import os
import sys
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path

from gerefa.errors import GerefaError

LOCK_TIMEOUT_SECONDS = 180
LOCK_POLL_SECONDS = 0.2


def cache_folder(name: str) -> Path:
    """Return a folder under the user's cache directory."""
    base = os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache"
    return Path(base) / name


@contextlib.contextmanager
def lock(path: Path, turns: int = 1) -> Iterator[None]:
    """Wait until no other process holds this, for at most this many logins."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handle = path.open("w")
    except OSError as error:
        msg = f"can't write to the credential cache: {error}"
        raise GerefaError(msg) from error
    with handle:
        deadline = time.monotonic() + turns * LOCK_TIMEOUT_SECONDS
        waiting = False
        while True:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if not waiting:
                    print("Waiting for a login in another terminal.", file=sys.stderr)
                    waiting = True
                if time.monotonic() > deadline:
                    msg = "another terminal has had a login open for too long"
                    raise GerefaError(msg) from None
                time.sleep(LOCK_POLL_SECONDS)
        yield


def write_private(path: Path, text: str) -> None:
    """Replace a file in one step. It is never readable by anyone else."""
    # mkstemp creates the file with mode 0600.
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        Path(temporary).replace(path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise
