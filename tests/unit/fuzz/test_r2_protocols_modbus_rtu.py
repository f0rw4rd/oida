"""Round-2 regression tests for fuzz/protocols/modbus/rtu.py."""

import pytest
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.protocols.modbus.rtu import ModbusRTUFuzzer

WRITE_FCS = {0x05, 0x06, 0x0F, 0x10, 0x16, 0x17}


class _Factory:
    def create_connection(self, *a, **k):
        return None


def _frames(tmp_path, **opts):
    cfg = FuzzerConfig(
        target_ip="/dev/ttyUSB0",
        target_port=0,
        session_filename=str(tmp_path / "s"),
        protocol_options={"serial_port": "/dev/ttyUSB0", **opts},
    )
    f = ModbusRTUFuzzer(config=cfg, connection_factory=_Factory())
    node = next(
        n
        for n in f.session.nodes.values()
        if getattr(n, "name", None) == "RTU_Slave_Address_Overflow"
    )
    return [
        node.render(MutationContext(mutations={x.qualified_name: x for x in m}))
        for m in node.get_mutations()
    ]


@pytest.mark.parametrize("enable_write", [False, True])
def test_no_broadcast_without_enable_broadcast(tmp_path, enable_write):
    frames = _frames(tmp_path, enable_write=enable_write, slave_address=7)
    assert frames
    assert all(fr[0] != 0 for fr in frames)
    assert not any(fr[0] == 0 and fr[1] in WRITE_FCS for fr in frames)
    assert sum(fr[0] == 7 for fr in frames) > len(frames) // 2


def test_broadcast_swept_when_enabled(tmp_path):
    frames = _frames(tmp_path, enable_broadcast=True, slave_address=7)
    assert any(fr[0] == 0 for fr in frames)
    assert sum(fr[0] == 0 for fr in frames) < len(frames) // 2
