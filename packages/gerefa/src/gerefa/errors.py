"""Errors that end a run with a message instead of a traceback."""


class GerefaError(Exception):
    """The run can't continue. The message tells the person what to do."""


class UsageError(GerefaError):
    """The command line is wrong."""


class NotLoggedInError(GerefaError):
    """The credential exists, but someone has to log in to get it."""


class UnavailableError(GerefaError):
    """This environment doesn't have the credential at all."""
