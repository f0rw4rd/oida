"""_fuzz_node must restore an empty-but-valid original value.

``_fuzz_node`` captured
``original = await read_value()`` (always bytes) and restored with the
truthiness guard ``if original: await write_value(original)``. For a node
whose value reads back as empty/None - encoded to ``b""`` - the guard was
falsy, so the restore was skipped and the node was left holding the last
fuzz payload. The guard must be ``original is not None`` so empty-but-valid
originals are written back.
"""

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from oida.protocols.opcua.helpers import _asyncua, ua
from oida.protocols.opcua.mixins.fuzz import FuzzMixin
from tests.service_gate import require_service


class _FuzzHarness(FuzzMixin):
    def __init__(self, node):
        self.args = SimpleNamespace(confirm=True)
        self.logger = MagicMock()
        client = MagicMock()
        client.get_node = MagicMock(return_value=node)
        self._client = client


def _make_empty_value_node():
    """A Variable node whose value reads back as None (encodes to b"")."""
    node = MagicMock()
    node.read_node_class = AsyncMock(return_value=ua.NodeClass.Variable)
    # read_value() -> None means read_value() helper returns b"" (falsy).
    node.read_value = AsyncMock(return_value=None)
    node.write_value = AsyncMock()
    return node


class TestFuzzNodeRestoresEmptyOriginal(unittest.IsolatedAsyncioTestCase):
    async def test_empty_original_is_restored(self):
        if not _asyncua.is_available:
            require_service("asyncua not available")

        node = _make_empty_value_node()
        harness = _FuzzHarness(node)

        # One deterministic, non-empty fuzz payload so the node ends the loop
        # holding b"\xff\xff" - the restore must overwrite it back to b"".
        def _fake_fuzz(original, count=10, **kwargs):
            yield (b"\xff\xff", "payload")

        with patch("oida.utils.fuzzer.fuzz", _fake_fuzz), patch("asyncio.sleep", new=AsyncMock()):
            result = await harness._fuzz_node("ns=2;i=1", iterations=1)

        self.assertIsNotNone(result)
        # The final write_value call must restore the original empty bytes,
        # not leave the node holding the b"\xff\xff" payload.
        last_written = node.write_value.await_args_list[-1].args[0]
        self.assertEqual(last_written, b"")
        self.assertGreaterEqual(node.write_value.await_count, 2)


class TestFuzzNodeAllWritesRejected(unittest.IsolatedAsyncioTestCase):
    async def test_no_restore_failure_when_no_write_landed(self):
        # A node that rejects every write was never modified: no restore is
        # needed, and the scan must not report "device left in modified state".
        if not _asyncua.is_available:
            require_service("asyncua not available")

        node = _make_empty_value_node()
        node.read_value = AsyncMock(return_value=1.5)
        node.write_value = AsyncMock(side_effect=RuntimeError("BadNotWritable"))
        harness = _FuzzHarness(node)
        harness.results = {"data": {}}

        def _fake_fuzz(original, count=10, **kwargs):
            yield (b"\xff\xff\xff\xff", "payload")
            yield (b"\x00\x00\x80\x7f", "payload")

        with patch("oida.utils.fuzzer.fuzz", _fake_fuzz), patch("asyncio.sleep", new=AsyncMock()):
            result = await harness._fuzz_node("ns=2;i=10", iterations=2)

        self.assertEqual(result["restore_failures"], 0)
        self.assertNotEqual(harness.results.get("success"), False)
        self.assertEqual(node.write_value.await_count, 2)  # the two fuzz writes only


if __name__ == "__main__":
    unittest.main()
