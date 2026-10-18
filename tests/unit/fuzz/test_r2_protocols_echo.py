"""Round-2 regressions for the echo fuzzer."""

from unittest.mock import MagicMock

from boofuzz import Group
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig
from oida.fuzz.protocols.echo import EchoFuzzer


def _fuzzer(**opts):
    cfg = FuzzerConfig(target_ip="127.0.0.1", target_port=7, protocol="echo", protocol_options=opts)
    return EchoFuzzer(cfg)


def _requests(f):
    f._session = MagicMock()
    f._define_protocol()
    return {c.args[0].name: c.args[0] for c in f._session.connect.call_args_list}


def _sent(req):
    return {req.render(MutationContext(m)) for m in req.get_mutations()}


def test_first_group_value_is_transmitted():
    reqs = _requests(_fuzzer(use_udp=True))
    expect = {
        "Quick_Coverage": b"Hello Echo",
        "Buffer_Overflow": b"A" * 256,
        "UDP_Fragmentation_Attack": b"F" * 1473,
        "UDP_Amplification": b"A",
        "UDP_MTU_Boundary": b"M" * 576,
        "UDP_Zero_Length": b"",
    }
    for name, first in expect.items():
        assert any(isinstance(c, Group) for c in reqs[name].stack), name
        assert first in _sent(reqs[name]), name


def test_udp_monitor_gets_restart_command():
    cfg = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=7,
        protocol="echo",
        restart_command=["true"],
        protocol_options={"use_udp": True},
    )
    f = EchoFuzzer(cfg)
    assert f.monitor.monitors[0].restart_command == ["true"]
