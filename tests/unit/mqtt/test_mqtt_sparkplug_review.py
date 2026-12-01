"""Regression tests from the bug hunt: Sparkplug alias scoping and hostile metrics."""

from types import SimpleNamespace
from unittest.mock import MagicMock


from oida.protocols.mqtt.mixins.topic_discovery import TopicDiscoveryMixin


def _varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | (0x80 if n else 0))
        if not n:
            return bytes(out)


def _ld(field, data):
    return _varint(field << 3 | 2) + _varint(len(data)) + data


def _alias_metric(alias, value, name=None):
    body = b""
    if name:
        body += _ld(1, name.encode())
    body += _varint(2 << 3) + _varint(alias)
    body += _varint(4 << 3) + _varint(3)  # Int32
    body += _varint(10 << 3) + _varint(value)
    return _ld(2, body)


def _payload(seq, *metrics):
    return _varint(3 << 3) + _varint(seq) + b"".join(metrics)


def _enumerate(msgs):
    host = SimpleNamespace(logger=MagicMock(), timeout=0)
    conn = MagicMock()

    def loop_start():
        for topic, payload in msgs:
            conn.on_message(conn, None, SimpleNamespace(topic=topic, payload=payload))

    conn.loop_start.side_effect = loop_start
    return TopicDiscoveryMixin._enumerate_sparkplug(host, conn)


class TestAliasScopePerDevice:
    def test_ddata_alias_resolves_within_its_own_device(self):
        result = _enumerate(
            [
                ("spBv1.0/g/NBIRTH/n", _payload(0)),
                ("spBv1.0/g/DBIRTH/n/devA", _payload(1, _alias_metric(1, 0, "A/Temperature"))),
                ("spBv1.0/g/DBIRTH/n/devB", _payload(2, _alias_metric(1, 0, "B/Pressure"))),
                ("spBv1.0/g/DDATA/n/devA", _payload(3, _alias_metric(1, 21))),
                ("spBv1.0/g/DDATA/n/devB", _payload(4, _alias_metric(1, 22))),
            ]
        )
        by_dev = {m["device"]: m["name"] for m in result["metrics"] if m["value"] in (21, 22)}
        assert by_dev == {"devA": "A/Temperature", "devB": "B/Pressure"}

    def test_nbirth_resets_node_and_device_maps(self):
        result = _enumerate(
            [
                ("spBv1.0/g/NBIRTH/n", _payload(0, _alias_metric(1, 0, "Old/Node"))),
                ("spBv1.0/g/DBIRTH/n/devA", _payload(1, _alias_metric(1, 0, "Old/Dev"))),
                ("spBv1.0/g/NBIRTH/n", _payload(0, _alias_metric(2, 0, "New/Node"))),
                ("spBv1.0/g/NDATA/n", _payload(1, _alias_metric(1, 5))),
                ("spBv1.0/g/DDATA/n/devA", _payload(2, _alias_metric(1, 6))),
            ]
        )
        data = {m["value"]: m["name"] for m in result["metrics"] if m["value"] in (5, 6)}
        assert data == {5: "", 6: ""}

    def test_ndata_uses_node_map(self):
        result = _enumerate(
            [
                ("spBv1.0/g/NBIRTH/n", _payload(0, _alias_metric(1, 0, "Node/M"))),
                ("spBv1.0/g/DBIRTH/n/devA", _payload(1, _alias_metric(1, 0, "Dev/M"))),
                ("spBv1.0/g/NDATA/n", _payload(2, _alias_metric(1, 9))),
            ]
        )
        assert [m["name"] for m in result["metrics"] if m["value"] == 9] == ["Node/M"]
