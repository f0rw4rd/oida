"""OPC UA: --test-rbac success reflects the result; input password never logged.

Regressions: (A) --test-rbac stamped success=True even when every auth method
failed to connect (closed port) or when too few methods were given; (B) the
runner logged ``Authenticating: user:password``. Both run against a closed
local port, so no docker/network is needed.
"""

import asyncio
import logging
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from oida.protocols.opcua.mixins.credentials import CredentialsMixin

SECRET = "SuperSecret99"


class _RefusingClient:
    """Stand-in for asyncua.Client: every connect is refused, no socket."""

    def __init__(self, *a, **k):
        pass

    def set_user(self, *a):
        pass

    def set_password(self, *a):
        pass

    async def set_security_string(self, *a):
        pass

    async def connect(self):
        raise ConnectionRefusedError(111, "Connect call failed")

    async def disconnect(self):
        pass


class _ListHandler(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


def _scan(*extra):
    """Run the opcua runner with connects refused; return (results, log text).

    Captures the runner's own ICSLogger output (patched _emit) and every
    stdlib log record via a handler on the root logger, so the result does
    not depend on pytest/xdist stdout capture or on any socket timing.
    """
    from oida.cli import gen_cli_args
    from oida.protocols.opcua.cli_runner import opcua
    from oida.utils.ics_logger import ICSLogger

    # Pass argv explicitly: gen_cli_args() otherwise sniffs sys.argv (the
    # pytest/xdist command line) to pick which protocol parsers to load.
    argv = ["opcua", "opc.tcp://127.0.0.1:1", *extra]
    args = gen_cli_args(argv).parse_args(argv)
    emitted = []
    handler = _ListHandler()
    root = logging.getLogger()
    old_level = root.level
    root.addHandler(handler)
    root.setLevel(logging.DEBUG)
    factory = lambda: _RefusingClient  # noqa: E731
    try:
        with (
            patch.object(ICSLogger, "_emit", lambda self, sigil, body: emitted.append(body)),
            patch("oida.protocols.opcua.cli_runner._get_client_class", factory),
            patch("oida.protocols.opcua.mixins.credentials._get_client_class", factory),
        ):
            runner = opcua(args, MagicMock(), args.target)  # scans on construct
    finally:
        root.removeHandler(handler)
        root.setLevel(old_level)
    return runner.results, "\n".join(emitted + handler.lines)


def test_rbac_all_disconnected_is_failure():
    result, _ = _scan("-u", "admin", "-P", SECRET, "--test-rbac")
    assert result["success"] is False
    assert result.get("error")


def test_rbac_needs_multiple_methods_stamps_failure():
    class H(CredentialsMixin):
        def __init__(self):
            self.args = SimpleNamespace(timeout=1)
            self.logger = MagicMock()
            self.results = {"data": {}, "success": None}

    h = H()
    asyncio.run(h._test_rbac("opc.tcp://127.0.0.1:1", [], []))
    # Anonymous is auto-added; with no creds there is only one method.
    if h.results["success"] is not False:
        pytest.fail(f"expected success=False, got {h.results['success']!r}")
    assert "multiple auth methods" in h.results["error"]


def test_input_password_not_logged():
    result, output = _scan("-u", "admin", "-P", SECRET)
    assert SECRET not in output
    assert "admin" in output
    assert result["success"] is False
