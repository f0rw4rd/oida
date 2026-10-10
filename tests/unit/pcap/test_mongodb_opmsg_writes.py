"""MongoDB OP_MSG write commands are counted as writes.

Modern drivers send every command, writes included, as OP_MSG (2013); the
command is the first element of the body document. The listener only knew
the legacy OP_INSERT/OP_UPDATE/OP_DELETE opcodes, so an OP_MSG insert or
delete was never recorded as a write.

Fixture oida_mongodb_opmsg_writes.pcap, per tshark (mongo.element.name of
client OP_MSGs with response_to 0): insert, find, delete, each answered by
a server OP_MSG reply. Expected: 2 writes (insert + delete), the find and
the replies are not writes.
"""

from oida.pcap.mongodb import MongoDBPassiveListener
from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

OPMSG_PCAP = FIXTURES_ROOT / "mongodb" / "oida_mongodb_opmsg_writes.pcap"


@requires_pyshark
def test_opmsg_insert_and_delete_are_writes(capsys):
    _skip_unless_exists(OPMSG_PCAP)
    PcapScanner(str(OPMSG_PCAP), args={"protocols": "mongodb"}).run_scan()
    out = capsys.readouterr().out
    assert "MONGODB WRITE: 10.0.0.5 -> 10.0.0.9 (2 writes)" in out
    assert "MONGODB: 6 interactions (3 req, 1 client -> 1 server) - 2 writes" in out


class _Layer:
    def __init__(self, **fields):
        for k, v in fields.items():
            setattr(self, k, v)


class _FakePacket:
    def __init__(self, src_ip, dst_ip, src_port, dst_port, mongo_fields):
        self.ip = _Layer(src=src_ip, dst=dst_ip)
        self.tcp = _Layer(srcport=src_port, dstport=dst_port, stream="0")
        self.mongo = _Layer(**mongo_fields)


def test_opmsg_write_records_command_and_collection():
    listener = MongoDBPassiveListener(interface="lo", timeout=1)
    listener.process_packet(
        _FakePacket(
            "10.0.0.5",
            "10.0.0.9",
            40000,
            27017,
            {
                "opcode": "2013",
                "response_to": "0x00000000",
                "element_name": ["delete", "$db"],
                "element_type": ["0x02", "0x02"],
                "element_value_string": ["coll", "mydb"],
            },
        )
    )
    ops = listener._write_ops
    assert len(ops) == 1
    assert ops[0]["operation"] == "OP_MSG delete"
    assert ops[0]["collection"] == "mydb.coll"
    assert "mydb" in listener.databases_seen


def test_opmsg_reply_and_read_command_are_not_writes():
    listener = MongoDBPassiveListener(interface="lo", timeout=1)
    # A server reply whose first element happens to be "insert" style data.
    listener.process_packet(
        _FakePacket(
            "10.0.0.9",
            "10.0.0.5",
            27017,
            40000,
            {"opcode": "2013", "response_to": "0x0000000a", "element_name": ["n", "ok"]},
        )
    )
    listener.process_packet(
        _FakePacket(
            "10.0.0.5",
            "10.0.0.9",
            40000,
            27017,
            {"opcode": "2013", "response_to": "0x00000000", "element_name": ["find", "$db"]},
        )
    )
    assert listener._write_ops == []
