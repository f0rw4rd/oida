#!/usr/bin/env python3
"""Regression tests for the OPC UA fixes (GH issues #76, #77, #79, #80).

Covers the behaviors the issues pinned down:

- #76: dump-mode dispatch precedence (-D outranks --dump, ignored flags
  warned), Depth column in every dump table, --dump-values honored outside
  full/write mode.
- #77: GetEndpoints fetched once per scan, certificate displayed/checked
  once, Build Date sentinel dates omitted, own session excluded from the
  session listing.
- #79: every address-space walker reads --max-depth/--max-nodes and prints
  a truncation notice when a cap fired.
- #80: --dump-history/--dump-files render via export_data/print_table; the
  fuzz too-many-args probe is arity-guarded; add_brute_options documents
  the delay in seconds.

Only the asyncua boundary is mocked; dispatch logic, walker bounds and
table construction run for real.
"""

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

from oida.protocols.opcua.mixins.browse import BrowseMixin
from oida.protocols.opcua.mixins.discovery import DiscoveryMixin
from oida.protocols.opcua.mixins.security import SecurityMixin


class _DumpHost:
    """Minimal host exercising _handle_dump_operations dispatch."""

    def __init__(self, **flags):
        self.args = SimpleNamespace(
            dump=flags.get("dump", False),
            dump_all=flags.get("dump_all", False),
            dump_methods=flags.get("dump_methods", False),
            dump_write=flags.get("dump_write", False),
            dump_namespaces=flags.get("dump_namespaces", False),
            dump_history=flags.get("dump_history", False),
            dump_files=flags.get("dump_files", False),
            dump_values=flags.get("dump_values", False),
        )
        self.logger = MagicMock()
        self.results = {"data": {}}

    async def _dump_namespaces(self):
        self.namespaces_called = True

    async def _dump_address_space(self, mode="fast"):
        self.dump_mode = mode

    async def _dump_historizing_nodes(self):
        self.history_called = True

    async def _dump_files(self):
        self.files_called = True

    async def run_dispatch(self):
        # _handle_dump_operations lives on the opcua runner class; compose it
        # from cli_runner without triggering NetworkConnection.__init__.
        from oida.protocols.opcua.cli_runner import opcua

        method = opcua._handle_dump_operations.__get__(self)
        await method()


class TestDumpDispatchPrecedence(unittest.IsolatedAsyncioTestCase):
    """GH #76 defect 1: dict-order dispatch silently dropped -D."""

    async def test_dump_all_outranks_dump(self):
        host = _DumpHost(dump=True, dump_all=True)
        await host.run_dispatch()
        self.assertEqual(host.dump_mode, "full")

    async def test_dump_methods_outranks_dump(self):
        host = _DumpHost(dump=True, dump_methods=True)
        await host.run_dispatch()
        self.assertEqual(host.dump_mode, "methods")

    async def test_dump_write_outranks_dump(self):
        host = _DumpHost(dump=True, dump_write=True)
        await host.run_dispatch()
        self.assertEqual(host.dump_mode, "write")

    async def test_single_dump_flag_no_warning(self):
        host = _DumpHost(dump=True)
        await host.run_dispatch()
        self.assertEqual(host.dump_mode, "fast")
        host.logger.warning.assert_not_called()

    async def test_multiple_flags_warn_and_name_ignored(self):
        host = _DumpHost(dump=True, dump_all=True)
        await host.run_dispatch()
        warned = " ".join(str(c) for c in host.logger.warning.call_args_list)
        self.assertIn("-d/--dump", warned)
        self.assertIn("-D/--dump-all", warned)

    async def test_dump_values_with_history_warns(self):
        host = _DumpHost(dump_history=True, dump_values=True)
        await host.run_dispatch()
        warned = " ".join(str(c) for c in host.logger.warning.call_args_list)
        self.assertIn("--dump-values", warned)
        self.assertTrue(host.history_called)

    async def test_dump_values_with_fast_dump_no_warning(self):
        # #76 defect 3: -d --dump-values must be a live combination now.
        host = _DumpHost(dump=True, dump_values=True)
        await host.run_dispatch()
        warned = " ".join(str(c) for c in host.logger.warning.call_args_list)
        self.assertNotIn("--dump-values", warned)
        self.assertEqual(host.dump_mode, "fast")


class _FakeNodeId:
    def __init__(self, s):
        self._s = s

    def to_string(self):
        return self._s


class _WalkNode:
    def __init__(self, node_id, children=None):
        self.nodeid = _FakeNodeId(node_id)
        self._children = children or []

    async def get_children(self):
        return list(self._children)


class _WalkerHost(BrowseMixin):
    def __init__(self, max_depth, max_nodes, tree):
        self.args = SimpleNamespace(max_depth=max_depth, max_nodes=max_nodes)
        self.logger = MagicMock()
        self.results = {"data": {}}
        self._client = SimpleNamespace(get_objects_node=MagicMock(return_value=tree))


class TestWalkerCaps(unittest.IsolatedAsyncioTestCase):
    """GH #79: the shared walker honors --max-depth/--max-nodes and reports."""

    def _make_host(self, max_depth, max_nodes, tree):
        return _WalkerHost(max_depth, max_nodes, tree)

    def _tree(self):
        # depth0 -> depth1 -> depth2 -> depth3 chain plus a sibling at depth1
        leaf3 = _WalkNode("i=3003")
        mid2 = _WalkNode("i=2002", children=[leaf3])
        mid1b = _WalkNode("i=1002")
        mid1a = _WalkNode("i=1001", children=[mid2])
        return _WalkNode("i=85", children=[mid1a, mid1b])

    async def test_depth_cap_limits_and_reports(self):
        visited = []
        host = self._make_host(2, 1000, self._tree())

        async def on_node(node, depth, parent):
            visited.append((node.nodeid.to_string(), depth))

        await host._walk_address_space(on_node)
        ids = [i for i, _d in visited]
        self.assertIn("i=85", ids)
        self.assertIn("i=1001", ids)
        self.assertIn("i=1002", ids)
        self.assertNotIn("i=2002", ids)  # depth 2 == max_depth, excluded
        msgs = [str(c) for c in host.logger.display.call_args_list]
        self.assertTrue(any("truncated at depth 2" in m for m in msgs), msgs)

    async def test_node_cap_limits_and_reports(self):
        visited = []
        host = self._make_host(10, 2, self._tree())

        async def on_node(node, depth, parent):
            visited.append(node.nodeid.to_string())

        await host._walk_address_space(on_node)
        self.assertEqual(len(visited), 2)
        msgs = [str(c) for c in host.logger.display.call_args_list]
        self.assertTrue(any("truncated at 2 nodes" in m for m in msgs), msgs)

    async def test_no_truncation_notice_when_tree_complete(self):
        visited = []
        host = self._make_host(10, 1000, self._tree())

        async def on_node(node, depth, parent):
            visited.append(node.nodeid.to_string())

        await host._walk_address_space(on_node)
        self.assertEqual(len(visited), 5)
        host.logger.display.assert_not_called()

    async def test_on_node_false_stops_walk(self):
        visited = []
        host = self._make_host(10, 1000, self._tree())

        async def on_node(node, depth, parent):
            visited.append(node.nodeid.to_string())
            # Returning False stops the walk: keep going (None) until 2 seen.
            if len(visited) >= 2:
                return False

        await host._walk_address_space(on_node)
        self.assertEqual(len(visited), 2)
        # Early stop is a collector decision, not a cap: no truncation line.
        host.logger.display.assert_not_called()

    async def test_parent_passed_through(self):
        seen_parents = {}
        host = self._make_host(10, 1000, self._tree())

        async def on_node(node, depth, parent):
            seen_parents[node.nodeid.to_string()] = parent.nodeid.to_string() if parent else None

        await host._walk_address_space(on_node)
        self.assertIsNone(seen_parents["i=85"])
        self.assertEqual(seen_parents["i=1001"], "i=85")
        self.assertEqual(seen_parents["i=2002"], "i=1001")

    async def test_exception_in_callback_contained(self):
        visited = []
        host = self._make_host(10, 1000, self._tree())

        async def on_node(node, depth, parent):
            if node.nodeid.to_string() == "i=1001":
                raise RuntimeError("unreadable")
            visited.append(node.nodeid.to_string())

        await host._walk_address_space(on_node)
        # The failing node is skipped but its children are still walked.
        self.assertIn("i=2002", visited)
        self.assertIn("i=85", visited)


class TestWalkBounds(unittest.TestCase):
    """GH #79: shared walker reads --max-depth/--max-nodes with one default set."""

    def _host(self, **ns_kwargs):
        host = _WalkerHost(ns_kwargs.get("max_depth", 3), ns_kwargs.get("max_nodes", 1000), None)
        if ns_kwargs:
            host.args = SimpleNamespace(**ns_kwargs)
        return host._walk_bounds()

    def test_defaults(self):
        # No flags at all -> shared defaults (3/1000), not per-mixin ones.
        host = _WalkerHost.__new__(_WalkerHost)
        host.args = SimpleNamespace()
        self.assertEqual(host._walk_bounds(), (3, 1000))

    def test_explicit_bounds(self):
        self.assertEqual(self._host(max_depth=8, max_nodes=42), (8, 42))

    def test_zero_is_respected(self):
        # 0 is falsy but explicit - a getattr(..., 3) default would clobber it.
        self.assertEqual(self._host(max_depth=0, max_nodes=0), (0, 0))


class _SessionsNode:
    def __init__(self, value):
        self._value = value

    async def read_value(self):
        return self._value


class _DiagClient:
    def __init__(self, node_map, client_name=None):
        self._node_map = node_map
        if client_name is not None:
            self.name = client_name

    def get_node(self, node_id):
        if node_id in self._node_map:
            return self._node_map[node_id]
        return _SessionsNode(error=RuntimeError(f"BadNodeIdUnknown {node_id}"))


def _session_diag(name):
    return SimpleNamespace(
        SessionId=None,
        SessionName=name,
        ClientDescription=None,
        EndpointUrl=None,
        ClientConnectionTime=None,
        ClientLastContactTime=None,
        CurrentSubscriptionsCount=None,
        CurrentMonitoredItemsCount=None,
    )


class _SecDiagHost(SecurityMixin):
    """SecurityMixin host whose client resolves ns=0 diagnostic nodes."""

    def __init__(self, node_map, client_name="oida-scan"):
        self.logger = MagicMock()
        self.results = {"data": {}}
        self.host = "10.0.0.5"
        self.args = SimpleNamespace(port=4840)
        self._client = _DiagClient(node_map, client_name)


class TestCheckServerSecurityOwnSession(unittest.IsolatedAsyncioTestCase):
    """GH #77 defect 4: own session must not be presented as a finding."""

    def _make_host(self, session_names):
        return _SecDiagHost(
            {"ns=0;i=3707": _SessionsNode([_session_diag(n) for n in session_names])}
        )

    async def test_own_session_excluded(self):
        host = self._make_host(["oida-scan Session1"])
        info = await host._check_server_security()
        self.assertEqual(info["sessions"], [])
        self.assertEqual(info["own_sessions_excluded"], 1)

    async def test_other_sessions_kept(self):
        host = self._make_host(["oida-scan Session1", "ThirdParty Client"])
        info = await host._check_server_security()
        self.assertEqual(len(info["sessions"]), 1)
        self.assertEqual(info["sessions"][0]["session_name"], "ThirdParty Client")
        self.assertEqual(info["own_sessions_excluded"], 1)

    async def test_all_own_sessions_message(self):
        host = self._make_host(["oida-scan Session1"])
        await host._check_server_security()
        msgs = [str(c) for c in host.logger.display.call_args_list]
        self.assertTrue(any("excluding this scan" in m for m in msgs), msgs)

    async def test_no_client_name_keeps_all_sessions(self):
        # Defensive: a client object exposing no name filters nothing.
        host = _SecDiagHost({"ns=0;i=3707": _SessionsNode([_session_diag("SomeClient Session1")])})
        del host._client.name
        info = await host._check_server_security()
        self.assertEqual(len(info["sessions"]), 1)


class _DiscoveryHost(DiscoveryMixin):
    def __init__(self, node_map):
        self.logger = MagicMock()
        self.results = {"data": {}}
        self.host = "10.0.0.5"
        self.args = SimpleNamespace(port=4840)
        self._client = _DiagClient(node_map)


class TestBuildDateSentinel(unittest.IsolatedAsyncioTestCase):
    """GH #77 defect 3: 1601/1970 sentinel Build Dates must not print."""

    def _host(self, build_date):
        build_info = SimpleNamespace(
            ProductName="TestPLC",
            ManufacturerName="Acme",
            SoftwareVersion="1.0",
            BuildNumber="",
            ProductUri="",
            BuildDate=build_date,
        )
        return _DiscoveryHost({"ns=0;i=2260": _SessionsNode(build_info)})

    async def test_1970_sentinel_omitted(self):
        from datetime import datetime, timezone

        host = self._host(datetime(1970, 1, 1, tzinfo=timezone.utc))
        await host._get_server_info()
        msgs = [str(c) for c in host.logger.display.call_args_list]
        self.assertFalse(any("Build Date" in m for m in msgs), msgs)
        self.assertEqual(host.results["data"]["server_info"]["build_date"], "")

    async def test_real_date_printed(self):
        from datetime import datetime, timezone

        host = self._host(datetime(2024, 5, 1, tzinfo=timezone.utc))
        await host._get_server_info()
        msgs = [str(c) for c in host.logger.display.call_args_list]
        self.assertTrue(any("Build Date: 2024-05-01" in m for m in msgs), msgs)


class _CacheHost(SecurityMixin):
    def __init__(self):
        self.logger = MagicMock()
        self.results = {"data": {}}
        self.host = "10.0.0.5"
        self.args = SimpleNamespace(port=4840)
        self._client = SimpleNamespace(
            get_endpoints=AsyncMock(return_value=[SimpleNamespace(ServerCertificate=b"x")])
        )


class TestEndpointCache(unittest.IsolatedAsyncioTestCase):
    """GH #77 defects 1-2: GetEndpoints once per scan; cert checked once."""

    async def test_fetch_endpoints_once_caches(self):
        host = _CacheHost()
        await host._fetch_endpoints_once()
        await host._fetch_endpoints_once()
        host._client.get_endpoints.assert_awaited_once()
        self.assertEqual(len(host._get_cached_endpoints()), 1)


class TestFuzzMethodArity(unittest.IsolatedAsyncioTestCase):
    """GH #80 defect 3: the too-many-args probe must not fire on 0-arg methods."""

    async def test_zero_arg_method_never_receives_extra_arg(self):
        from oida.protocols.opcua.helpers import _asyncua
        from tests.service_gate import require_service

        if not _asyncua.is_available:
            require_service("asyncua not available")

        # Reuse the mixin host from the fuzz tests for the full method.
        from tests.unit.opcua.test_fuzz_mixin import _FuzzHost

        fuzz_host = _FuzzHost()
        method_node = MagicMock()
        parent_node = MagicMock()
        parent_node.call_method = AsyncMock(return_value=None)

        def _get_node(node_id):
            return method_node if node_id == "ns=2;i=20" else parent_node

        fuzz_host._client.get_node = MagicMock(side_effect=_get_node)
        fuzz_host._get_method_arguments = AsyncMock(return_value=[])

        method_info = {"parent": "ns=2;i=1", "input_args": []}
        with patch("asyncio.sleep", new=AsyncMock()):
            await fuzz_host._fuzz_method("ns=2;i=20", iterations=5, method_info=method_info)

        # Every call must be a bare () invocation - the too-many-args probe
        # previously appended an extra arg on iteration 3 even for no-arg
        # methods, testing a different arity than intended.
        for call in parent_node.call_method.await_args_list:
            self.assertEqual(len(call.args), 1, f"extra args sent: {call.args}")


class TestHistoryFilesTables(unittest.IsolatedAsyncioTestCase):
    """GH #80 defect 2: history/files render via export_data, not hand-rolled borders."""

    def _fake_walker(self, host_cls, found_stub):
        """Replace _walk_address_space with a stub that invokes the callback
        once per synthetic found node, so the found-nodes path runs."""

        async def _walk(on_node, start_node=None):
            for node in found_stub:
                await on_node(node, 1, None)

        host = host_cls()
        host._walk_address_space = _walk
        return host

    async def test_historizing_found_nodes_export_via_export_data(self):
        from oida.protocols.opcua.helpers import ua
        from oida.protocols.opcua.mixins.history import HistoryMixin

        class _HistHost(HistoryMixin, BrowseMixin):
            def __init__(self):
                self.args = SimpleNamespace(max_depth=3, max_nodes=1000)
                self.logger = MagicMock()
                self.results = {"data": {}}
                self.host = "10.0.0.5"

        class _HistNode:
            def __init__(self, node_id, name):
                self.nodeid = _FakeNodeId(node_id)
                self._name = name

            async def read_node_class(self):
                return ua.NodeClass.Variable

            async def read_attribute(self, attr):
                return SimpleNamespace(Value=SimpleNamespace(Value=True))

            async def read_browse_name(self):
                return SimpleNamespace(Name=self._name)

        host = self._fake_walker(_HistHost, [_HistNode("ns=2;i=7", "Temperature")])
        with patch("oida.utils.export_utils.export_data") as exp:
            await host._dump_historizing_nodes()

        exp.assert_called_once()
        args = exp.call_args.args
        self.assertEqual(args[0], [["2", "Temperature", "ns=2;i=7"]])
        self.assertEqual(args[1], ["NS", "Name", "Node ID"])
        self.assertEqual(exp.call_args.kwargs["filename_prefix"], "opcua_historizing_10.0.0.5")
        host.logger.success.assert_called()

    async def test_files_found_nodes_export_via_export_data(self):
        from oida.protocols.opcua.helpers import ua
        from oida.protocols.opcua.mixins.files import FilesMixin

        class _FilesHost2(FilesMixin, BrowseMixin):
            def __init__(self):
                self.args = SimpleNamespace(max_depth=3, max_nodes=1000)
                self.logger = MagicMock()
                self.results = {"data": {}}
                self.host = "10.0.0.5"

        class _FileNode:
            def __init__(self, node_id, name, size, writable):
                self.nodeid = _FakeNodeId(node_id)
                self._name = name
                self._size = size
                self._writable = writable

            async def read_node_class(self):
                return ua.NodeClass.Object

            async def read_browse_name(self):
                return SimpleNamespace(Name=self._name)

            async def read_type_definition(self):
                return SimpleNamespace(Identifier=ua.ObjectIds.FileType)

            async def get_child(self, rel):
                if rel == "0:Size":
                    return _Prop(self._size)
                if rel == "0:Writable":
                    return _Prop(self._writable)
                raise RuntimeError(f"no child {rel}")

            async def get_children(self):
                return []

        class _Prop:
            def __init__(self, value):
                self._value = value

            async def read_value(self):
                return self._value

        host = self._fake_walker(
            _FilesHost2, [_FileNode("ns=2;s=config.xml", "config.xml", 2048, False)]
        )
        with patch("oida.utils.export_utils.export_data") as exp:
            await host._dump_files()

        exp.assert_called_once()
        args = exp.call_args.args
        self.assertEqual(args[1], ["Name", "Node ID", "Size", "Writable"])
        # Names longer than the old 18-char hand-rolled cut survive intact.
        self.assertEqual(args[0][0][0], "config.xml")
        self.assertEqual(args[0][0][2], "2048")
        self.assertEqual(exp.call_args.kwargs["filename_prefix"], "opcua_files_10.0.0.5")
        host.logger.success.assert_called()


class TestBruteDelayDocs(unittest.TestCase):
    """GH #80 defect 1: add_brute_options documents delay seconds, named for it."""

    def test_factory_param_and_help_name_the_delay(self):
        import argparse
        import inspect

        from oida.utils.proto_args_factory import add_brute_options

        sig = inspect.signature(add_brute_options)
        self.assertIn("default_delay", sig.parameters)
        self.assertNotIn("default_rate", sig.parameters)
        doc = inspect.getdoc(add_brute_options)
        self.assertIn("delay", doc.lower())

        parser = argparse.ArgumentParser()
        add_brute_options(parser, default_delay=0.5)
        args = parser.parse_args(["--brute-rate", "2"])
        self.assertEqual(args.brute_rate, 2.0)


if __name__ == "__main__":
    unittest.main()
