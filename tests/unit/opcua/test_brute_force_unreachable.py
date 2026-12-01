"""OPC UA brute force that tests nothing must not report success.

Regression: against an unreachable server every attempt was a connection
error ("0 of 9 credentials were actually tested") yet the run ended with
success=True, which reads as "no valid credentials" to the caller.
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from oida.protocols.opcua.mixins.credentials import CredentialsMixin
from tests.service_gate import require_import


class _Harness(CredentialsMixin):
    def __init__(self):
        self.args = SimpleNamespace(brute_rate=0, timeout=1, continue_on_success=False)
        self.logger = MagicMock()
        self.results = {"data": {}, "success": None}
        self.host = "127.0.0.1"
        self._original_url = "opc.tcp://127.0.0.1:4840"
        self.default_port = 4840


def _client_factory(exc):
    def make(url, timeout):
        client = MagicMock()
        client.connect = AsyncMock(side_effect=exc)
        client.disconnect = AsyncMock()
        return client

    return make


def _run(exc, users, passwords):
    h = _Harness()
    with patch(
        "oida.protocols.opcua.mixins.credentials._get_client_class",
        return_value=_client_factory(exc),
    ):
        asyncio.run(h._brute_force_credentials(users, passwords))
    return h


def test_unreachable_server_fails_the_run():
    h = _run(ConnectionRefusedError(111, "Connection refused"), ["a", "b", "c"], ["x", "y", "z"])
    assert h.results["data"]["brute_force"]["tested"] == 0
    assert h.results["success"] is False
    assert "0 of 9" in h.results["error"]


def test_server_that_rejects_credentials_leaves_success_to_runner():
    require_import("asyncua")
    from oida.protocols.opcua.helpers import ua

    rejection = ua.UaStatusCodeError(ua.StatusCodes.BadUserAccessDenied)
    h = _run(rejection, ["a"], ["x", "y"])
    assert h.results["data"]["brute_force"]["tested"] == 2
    assert h.results["success"] is None


def test_empty_username_is_skipped_not_tested_as_anonymous():
    """asyncua turns an empty username into an anonymous activation, so the
    pair must not reach connect() nor count as tested."""
    h = _Harness()
    clients = []

    def make(url, timeout):
        client = MagicMock()
        client.connect = AsyncMock()
        client.disconnect = AsyncMock()
        clients.append(client)
        return client

    with patch("oida.protocols.opcua.mixins.credentials._get_client_class", return_value=make):
        asyncio.run(h._brute_force_credentials([":hunter2"], []))
    assert clients == []
    bf = h.results["data"]["brute_force"]
    assert bf["tested"] == 0 and bf["valid"] == [] and bf["skipped_unsendable"] == 1
    assert h.results["success"] is False


def _parse(argv):
    import argparse
    from pathlib import Path

    import oida
    from oida.loader import ProtocolLoader

    loader = ProtocolLoader(str(Path(oida.__file__).parent / "protocols"))
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="protocol")
    std = argparse.ArgumentParser(add_help=False)
    std.add_argument("--debug", action="store_true")
    loader.load_proto_args("opcua").proto_args(sub, [std])
    return sub.choices["opcua"].parse_args(argv)


def test_wordlist_brute_force_requires_confirm(tmp_path):
    """A -u/-P file brute force is live logins: refused without --confirm."""
    from oida.protocols.opcua.cli_runner import opcua

    users = tmp_path / "u"
    users.write_text("admin\nroot\n")
    pwds = tmp_path / "p"
    pwds.write_text("a\nb\n")
    args = _parse(["127.0.0.1", "-p", "4840", "-u", str(users), "-P", str(pwds)])
    with patch(
        "oida.protocols.opcua.mixins.credentials._get_client_class",
    ) as get_client:
        result = opcua(args, None, "127.0.0.1").get_results()
    get_client.assert_not_called()
    assert result["success"] is False
    assert "confirm" in (result.get("error") or "").lower()
