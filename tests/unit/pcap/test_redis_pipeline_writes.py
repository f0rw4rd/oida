"""Redis pipelined commands are each recorded, and all write commands count.

A pipelined TCP segment carries several RESP command arrays. tshark lists
one resp.array.length per array but flattens every bulk string into one
list, so the listener used to read "SET a 1 SET b 2 DEL c" as a single SET.
WRITE_COMMANDS also lacked common writes such as INCRBY, HDEL and UNLINK.

Fixture oida_redis_pipeline.pcap, per tshark (resp.array.length of client
frames: "3,3,2", "3", "3", "2"): SET, SET, DEL in one segment, then INCRBY,
HDEL, UNLINK. All six are writes; before the fix the listener saw 1.
"""

from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

PIPELINE_PCAP = FIXTURES_ROOT / "redis" / "oida_redis_pipeline.pcap"


@requires_pyshark
def test_pipelined_commands_each_count_as_writes(capsys):
    _skip_unless_exists(PIPELINE_PCAP)
    PcapScanner(str(PIPELINE_PCAP), args={"protocols": "redis"}).run_scan()
    out = capsys.readouterr().out
    assert "REDIS WRITE: 10.0.0.5 -> 10.0.0.9 (6 writes)" in out
    assert "(6 req, 1 client -> 1 server) - 6 writes - SET 2, DEL 1" in out
