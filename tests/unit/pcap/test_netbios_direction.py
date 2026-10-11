"""NetBIOS name ownership and NBSS direction follow the sender's role.

D6: an NBNS Name Query names the host being looked for, not the requester.
The listener bound every queried name to the querier's IP, so on the godpi
capture MSHOME<1d> and HMNHD-TI1KLS<20> mapped to 192.168.1.107 (the
client) although tshark shows 192.168.1.111 answering for both.

D7: NBSS Session Messages flow both ways. Only Session Request (0x81) was a
request, so every SMB message the client sent to port 139 was tagged
"response". tshark on the same capture: 4051 Session Messages to 139/445,
4050 from it.
"""

from collections import Counter

from oida.pcap.netbios import NetBIOSPassiveListener

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

GODPI_PCAP = FIXTURES_ROOT / "netbios" / "github_godpi_netbios.pcap"
CLIENT = "192.168.1.107"
SERVER = "192.168.1.111"


def _run(display_filter: str) -> NetBIOSPassiveListener:
    import pyshark

    listener = NetBIOSPassiveListener(interface="lo", timeout=1)
    cap = pyshark.FileCapture(str(GODPI_PCAP), display_filter=display_filter, use_ek=True)
    try:
        for packet in cap:
            listener.process_packet(packet)
    finally:
        cap.close()
    return listener


@requires_pyshark
def test_queried_names_map_to_the_answering_host():
    _skip_unless_exists(GODPI_PCAP)
    listener = _run("nbns")
    owners = {key: info["ip"] for key, info in listener.name_table.items()}
    assert owners == {"MSHOME:1d": SERVER, "HMNHD-TI1KLS:20": SERVER}
    requester = listener.discovered_devices[f"netbios:{CLIENT}"]
    assert requester.name in ("", None)


@requires_pyshark
def test_nbss_direction_follows_session_server_port():
    _skip_unless_exists(GODPI_PCAP)
    # The first 200 frames hold the session setup plus both directions of
    # Session Messages; enough to pin the role without parsing 8k frames.
    listener = _run("nbss && frame.number <= 200")
    seen = Counter(
        (ix.direction, ix.src_ip, ix.operation)
        for ix in listener.interactions
        if ix.operation.startswith("NBSS")
    )
    assert seen[("request", CLIENT, "NBSS Session Message")] > 0
    assert seen[("response", SERVER, "NBSS Session Message")] > 0
    assert seen[("request", CLIENT, "NBSS Session Request")] > 0
    assert seen[("response", SERVER, "NBSS Positive Response")] > 0
    assert not [k for k in seen if (k[0] == "request") != (k[1] == CLIENT)]
