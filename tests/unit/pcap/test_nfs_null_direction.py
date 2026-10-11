"""NFS direction comes from rpc.msgtyp, not from the presence of a status.

A NULL reply carries no nfs.status, so it was tagged a request from the
server and each side showed up as both client and server. Pinned on
wireshark_nfsv3.pcap: tshark shows 58 CALLs (rpc.msgtyp 0) from
139.25.22.2 and 58 REPLYs from 139.25.22.102, one NULL each way.
"""

from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

PCAP = FIXTURES_ROOT / "nfs" / "wireshark_nfsv3.pcap"


@requires_pyshark
def test_null_reply_is_a_response(capsys):
    _skip_unless_exists(PCAP)
    PcapScanner(str(PCAP), args={"protocols": "nfs"}).run_scan()
    out = capsys.readouterr().out
    # Was "116 interactions (59 req, 2 clients -> 2 servers)" with 4 devices.
    assert "NFS: 116 interactions (58 req, 1 client -> 1 server) - 13 writes" in out
    assert "nfs: 2 devices" in out
