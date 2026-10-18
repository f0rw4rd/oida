"""Regression tests for review findings in fuzz/protocols/modbus/tcp.py.

1. enable_write / enable_broadcast were declared but never read, so write,
   mask-write, file-record and Unit-ID-0 broadcast frames were always sent.
2. ModbusMonitor ignored transport=udp, unit_id and monitor_host.
"""

import socket
import struct
import threading

import pytest

from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.monitors.industrial import ModbusMonitor
from oida.fuzz.protocols.modbus.tcp import ModbusFuzzer

# State-changing function codes (writes, mask/rw, file write, program ctl)
WRITE_FCS = {0x05, 0x06, 0x0F, 0x10, 0x15, 0x16, 0x17, 0x44, 0x45, 0x46, 0x47, 0x48}
# Diagnostics sub-functions that restart/disable/clear the device
STATE_SUBFUNCS = {0x0001, 0x0004, 0x000A, 0x0014}


class _Factory:
    def create_connection(self, *a, **k):
        class C:
            def open(self):
                pass

            def close(self):
                pass

            def send(self, data):
                pass

            def recv(self, n):
                return b""

        return C()


def _make(options=None, **kw):
    cfg = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=kw.pop("port", 502),
        session_filename="modbus_tcp_review_test",
        protocol="modbus",
        enumerate=False,
        protocol_options=options or {},
        **kw,
    )
    return ModbusFuzzer(config=cfg, connection_factory=_Factory())


def _nodes(fuzzer):
    return {n.name: n for n in fuzzer.session.nodes.values()}


def _walk(item):
    yield item
    for child in getattr(item, "stack", []) or []:
        yield from _walk(child)


def _group_values(node, name):
    out = []
    for p in _walk(node):
        if getattr(p, "name", None) == name and hasattr(p, "values"):
            out.extend(p.values)
    return out


WRITE_NODES = {
    "Write_Single",
    "Write_Multiple",
    "Read_Write_Multiple",
    "Mask_Write_Register",
    "File_Record",
    "Byte_Count_Boundary_Testing",
    "Write_Coils_Memory_Boundary",
    "Write_Holding_Registers_Memory_Boundary",
    "Combined_Write_Byte_Count_Mismatch",
    "Combined_Oversized_Fields",
    "System_Functions",
    "Error_Testing",
    "Trigger_Illegal_Data_Value",
    "Value_Boundary_Coils",
    "Value_Boundary_Registers",
    "Broadcast_Write_Single_Coil",
    "Broadcast_Write_Single_Register",
    "Broadcast_Write_Multiple_Coils",
    "Broadcast_Write_Multiple_Registers",
    "Broadcast_Diagnostics",
    "Broadcast_Cross_Function",
    "Broadcast_Boundary_Addresses",
    "Reserved_Unit_IDs_Write",
}


def test_write_disabled_sends_no_state_changing_request():
    nodes = _nodes(_make({"enable_write": False, "enable_broadcast": True}))
    present = WRITE_NODES & set(nodes)
    assert not present, f"write nodes still connected: {sorted(present)}"


def test_write_disabled_sweeps_exclude_write_fcs_and_state_subfunctions():
    nodes = _nodes(_make({"enable_write": False}))
    fcs = {v[0] for v in _group_values(nodes["Quick_FC_Coverage"], "Function_Code")}
    assert fcs and not (fcs & WRITE_FCS)
    subs = {struct.unpack(">H", v)[0] for v in _group_values(nodes["Diagnostic"], "Sub_Function")}
    assert subs and not (subs & STATE_SUBFUNCS)


def test_default_options_are_safe():
    nodes = _nodes(_make())
    assert not (WRITE_NODES & set(nodes))


def test_broadcast_disabled_emits_no_unit_zero_frame():
    nodes = _nodes(_make({"enable_write": True, "enable_broadcast": False}))
    assert not [n for n in nodes if n.startswith("Broadcast_")]
    assert "Reserved_Unit_IDs_Write" not in nodes
    assert "Reserved_Unit_IDs_Read" not in nodes


def test_opt_in_keeps_write_and_broadcast_nodes():
    nodes = _nodes(_make({"enable_write": True, "enable_broadcast": True}))
    assert {"Write_Single", "File_Record", "Mask_Write_Register"} <= set(nodes)
    assert "Broadcast_Write_Single_Coil" in nodes
    assert nodes["Broadcast_Write_Single_Coil"].render()[6] == 0x00
    fcs = {v[0] for v in _group_values(nodes["Quick_FC_Coverage"], "Function_Code")}
    assert fcs & WRITE_FCS


def test_broadcast_without_write_keeps_only_non_write_broadcast():
    nodes = _nodes(_make({"enable_write": False, "enable_broadcast": True}))
    assert "Broadcast_Read_Invalid" in nodes
    assert "Broadcast_Write_Single_Coil" not in nodes


# ---------------------------------------------------------------- monitor


def _modbus_monitor(fuzzer):
    ms = [m for m in fuzzer.monitor.monitors if isinstance(m, ModbusMonitor)]
    assert len(ms) == 1
    return ms[0]


def test_monitor_honours_monitor_host():
    m = _modbus_monitor(_make({}, monitor_host="10.9.9.9"))
    assert m.host == "10.9.9.9"


def test_monitor_probes_configured_unit_id():
    m = _modbus_monitor(_make({"unit_id": 7}))
    assert m._create_read_request()[6] == 7
    reply = struct.pack(">HHHBBBH", 1, 0, 5, 7, 3, 2, 0)
    assert m._reply_matches_probe(reply)


def test_monitor_udp_probe_uses_datagrams():
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", 0))
    port = u.getsockname()[1]

    def serve():
        d, a = u.recvfrom(256)
        u.sendto(d[:4] + struct.pack(">H", 5) + bytes([d[6], 3, 2, 0, 1]), a)

    threading.Thread(target=serve, daemon=True).start()
    try:
        m = _modbus_monitor(_make({"transport": "udp", "unit_id": 3}, port=port))
        assert m._check_alive_once() is True
    finally:
        u.close()


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
