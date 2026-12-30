"""Errors that end a run with a message instead of a traceback."""


class GerefaError(Exception):
    """The run can't continue. The message tells the person what to do."""


class UsageError(GerefaError):
    """The command line is wrong."""


class NotLoggedInError(GerefaError):
    """The credential isn't here yet. `login` is the command that gets it, if any."""

    def __init__(self, message: str, login: str | None = None) -> None:
        super().__init__(message)
        self.login = login


class UnavailableError(GerefaError):
    """This environment doesn't have the credential at all."""
