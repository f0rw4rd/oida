"""Map socket-level failures onto the exceptions boofuzz's session handles.

boofuzz's session loop catches ONLY its own ``BoofuzzTargetConnection*``
types: per-case send/recv handle Reset/Aborted/SSLError and per-case open()
handles FailedError/OutOfAvailableSockets. Any other exception (OSError,
ConnectionError, BlockingIOError, bare Exception, ssl.SSLError) escaping a
connection aborts the whole campaign instead of recording the failed case.
Connections in this package funnel their failures through these helpers.

``socket.timeout`` / ``TimeoutError`` are NOT mapped here: callers keep their
existing meaning (a silent recv returns ``b""``).
"""

import errno

from boofuzz import exception as bz

# send/recv errnos meaning "the peer tore the connection down" -> Reset.
# Everything else (EHOSTUNREACH, ENETUNREACH, EPERM, EACCES, EMSGSIZE, EBADF,
# ENOBUFS, persistent EAGAIN, unknown) -> Aborted.
RESET_ERRNOS = frozenset({errno.ECONNRESET, errno.ENETRESET, errno.EPIPE, errno.ECONNABORTED})


def _errno_of(exc: BaseException):
    return getattr(exc, "errno", None)


def _errmsg_of(exc: BaseException, msg: str | None) -> str:
    base = getattr(exc, "strerror", None) or str(exc)
    return f"{msg}: {base}" if msg else base


def aborted(exc: BaseException, msg: str | None = None) -> bz.BoofuzzTargetConnectionAborted:
    """Build a BoofuzzTargetConnectionAborted carrying ``exc``'s errno."""
    return bz.BoofuzzTargetConnectionAborted(
        socket_errno=_errno_of(exc), socket_errmsg=_errmsg_of(exc, msg)
    )


def reset(exc: BaseException, msg: str | None = None) -> bz.BoofuzzTargetConnectionReset:
    """Build a BoofuzzTargetConnectionReset carrying ``exc``'s errno."""
    return bz.BoofuzzTargetConnectionReset()  # boofuzz's Reset carries no fields


def open_failed(
    exc: BaseException, msg: str | None = None
) -> bz.BoofuzzTargetConnectionFailedError:
    """Build a BoofuzzTargetConnectionFailedError for a failed open()."""
    return bz.BoofuzzTargetConnectionFailedError(_errmsg_of(exc, msg))


def map_io_error(exc: BaseException, msg: str | None = None) -> bz.BoofuzzError:
    """Map an OSError from a send/recv context to a boofuzz exception.

    Reset for peer-teardown errnos (ECONNRESET/ENETRESET/EPIPE/ECONNABORTED),
    Aborted for everything else. Usage: ``raise map_io_error(e) from e``.
    """
    if _errno_of(exc) in RESET_ERRNOS:
        return reset(exc, msg)
    return aborted(exc, msg)
