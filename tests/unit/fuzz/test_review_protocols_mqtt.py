"""Regression tests for review findings in oida.fuzz.protocols.mqtt."""

import os
import socket
import threading

import pytest

from oida.fuzz.core.config import FuzzerConfig, MonitorConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols import PROTOCOL_FUZZERS


def _first_packets(tmp_path, protocol_options):
    """Run the fuzzer against a toy broker; return first byte per connection."""
    firsts = []
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(50)
    port = srv.getsockname()[1]
    stop = threading.Event()

    def handle(c):
        try:
            c.settimeout(2)
            d = c.recv(4096)
            if d:
                firsts.append(d[0])
                if d[0] >> 4 == 1:
                    c.sendall(b"\x20\x02\x00\x00")
                else:
                    return
            while c.recv(4096):
                pass
        except Exception:
            pass
        finally:
            c.close()

    def loop():
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except Exception:
                break
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    cfg = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=port,
        protocol="mqtt",
        session_filename=os.path.join(str(tmp_path), "s"),
        index_end=8,
        log_session=False,
        console_output=False,
        web_interface=False,
        enumerate=False,
        skip_pre_send_checks=True,
        monitor_config=MonitorConfig.parse("none"),
        boofuzz_db=False,
        reuse_target_connection=False,
    )
    cfg.protocol_options = dict(protocol_options)
    cfg.enabled_requests = ["MQTT_Topic_Boundary"]
    try:
        PROTOCOL_FUZZERS["mqtt"](cfg).fuzz_all()
    finally:
        stop.set()
        srv.close()
    return firsts


@pytest.mark.parametrize("opts", [{}, {"use_auth": True}], ids=["default", "use_auth"])
def test_every_connection_starts_with_connect(tmp_path, opts):
    firsts = _first_packets(tmp_path, opts)
    assert len(firsts) >= 5
    assert all(b >> 4 == 1 for b in firsts), [hex(b) for b in firsts]


def _varint(buf):
    value, shift = 0, 0
    for i, byte in enumerate(buf):
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return value, i + 1
    raise ValueError("unterminated varint")


def test_large_user_properties_lengths_match_bytes():
    config = FuzzerConfig(
        target_ip="127.0.0.1",
        target_port=1883,
        protocol_type=ProtocolType.TCP,
        enumerate=False,
    )
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    fuzzer = PROTOCOL_FUZZERS["mqtt"](config=config, connection_factory=MockConnectionFactory())
    session = fuzzer.session
    node = next(n for n in session.nodes.values() if n.name == "Large_User_Properties")

    def find_group(x):
        for ch in getattr(x, "stack", None) or []:
            if ch.name == "Properties":
                return ch
            found = find_group(ch)
            if found is not None:
                return found
        return None

    group = find_group(node)
    assert group is not None
    prop = b"\x26\x00\x04key1\x00\x04val1"
    counts = set()
    # boofuzz keeps the first value as the default and the rest in .values
    for value in [group.original_value(), *group.values]:
        declared, vlen = _varint(value)
        body = value[vlen:]
        assert declared == len(body)
        counts.add(len(body) // len(prop))
    assert counts == {10, 50, 100}
