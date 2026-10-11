"""Memcached: binary writes are recorded, and replies are not commands.

Binary Set/Add/Delete/Increment requests never reached the write list, and
every binary reply (same opcode as its request, magic 0x81) and every text
"STAT" reply line counted again in commands_seen. Pinned on the generated
fixtures (tshark): the binary capture has 13 requests (magic 0x80), 5 of
them writes (Set x2, Add, Delete, Increment); the text stats reply carries
memcache.command "STAT" from port 11211.
"""

from oida.pcap.memcached import MemcachedPassiveListener

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

BINARY = FIXTURES_ROOT / "memcached" / "generated_memcached_binary.pcap"
TEXT = FIXTURES_ROOT / "memcached" / "generated_memcached_text.pcap"


def _feed(path):
    import pyshark

    _skip_unless_exists(path)
    listener = MemcachedPassiveListener(interface="lo", timeout=1)
    cap = pyshark.FileCapture(
        str(path), display_filter=MemcachedPassiveListener.DISPLAY_FILTER, use_ek=True
    )
    try:
        for packet in cap:
            listener.process_packet(packet)
    finally:
        cap.close()
    return listener


@requires_pyshark
def test_binary_writes_recorded_and_replies_not_counted():
    listener = _feed(BINARY)
    writes = sorted(op["command"] for op in listener._write_ops)
    assert writes == ["Add", "Delete", "Increment", "Set", "Set"]
    assert [op["write_count"] for op in listener.get_write_operations()] == [5]
    # Was 31 (every reply counted, the 6-PDU stat reply six times).
    assert sum(listener.commands_seen.values()) == 13
    assert listener.commands_seen["Get"] == 2


@requires_pyshark
def test_text_stat_reply_is_not_a_command():
    listener = _feed(TEXT)
    assert not any(c.startswith("stat,") or c == "stat" for c in listener.commands_seen)
    assert listener.commands_seen["stats"] == 1
