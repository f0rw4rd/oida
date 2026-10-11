"""C37.118: every frame in a TCP segment is its own interaction.

Several C37.118 frames in one segment made the EK layer a list; get_field()
joined frtype into "0x0000,0x0000", which did not parse, so the segment was
dropped. Pinned on C37.118_2PMUsInSync_TCP.pcap (tshark: 2395 packets,
3010 frames: 1775 single, 609 doubled, 3 tripled data segments, 6 COMMAND,
2 CONFIG-2).
"""

from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

PCAP = FIXTURES_ROOT / "synchrophasor" / "C37.118_2PMUsInSync_TCP.pcap"


@requires_pyshark
def test_bundled_data_frames_are_counted(capsys):
    _skip_unless_exists(PCAP)
    PcapScanner(str(PCAP), args={"protocols": "synchrophasor"}).run_scan()
    out = capsys.readouterr().out
    # Was "1783 interactions".
    assert "SYNCHROPHASOR: 3010 interactions (6 req, 1 client -> 2 servers) - 6 control" in out
