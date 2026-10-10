"""A frame returning from the EtherCAT ring is not a second master.

The first slave sets the locally administered bit of the source MAC on the
way back, so the bootup capture shows every frame twice: 493 from
00:14:4f:23:98:cf and 493 from 02:14:4f:23:98:cf (tshark). The returning
copies were counted as a second master and every datagram twice. tshark
counts 530 write datagrams (5 APWR, 485 FPWR, 9 BWR, 31 LWR) from the
master.
"""

from oida.pcap.ethercat import EtherCATPassiveListener
from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

BOOTUP_PCAP = FIXTURES_ROOT / "ethercat" / "emreekin_ethercat_bootup.pcap"


@requires_pyshark
def test_returning_frames_do_not_double_the_master(capsys):
    _skip_unless_exists(BOOTUP_PCAP)
    PcapScanner(str(BOOTUP_PCAP), args={"protocols": "ethercat"}).run_scan()
    out = capsys.readouterr().out
    # Was "8533 interactions (8002 req, 2 clients -> 1 server) - 1060 writes"
    # with a second WRITE alert for 02:14:4f:23:98:cf and 2 devices.
    assert "ETHERCAT: 4532 interactions (4001 req, 1 client -> 1 server) - 530 writes" in out
    assert "02:14:4f:23:98:cf" not in out
    assert "ethercat: 1 devices" in out


def test_ring_origin_needs_a_known_master():
    lst = EtherCATPassiveListener(interface="lo", timeout=1)
    # A master with a locally administered MAC of its own is not a return.
    assert lst._ring_origin("02:11:22:33:44:55") is None
    lst._ensure_master("00:11:22:33:44:55")
    assert lst._ring_origin("02:11:22:33:44:55") == "00:11:22:33:44:55"
    assert lst._ring_origin("00:11:22:33:44:55") is None
