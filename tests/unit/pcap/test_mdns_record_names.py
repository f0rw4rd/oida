"""mDNS answers are named per record, not from the comma-joined name list.

A DNS-SD response carries PTR, TXT, SRV, AAAA and A records together. EK
mode hands dns.resp.name back as a list and get_field comma-joins it, so
the A record's device name became
"_raop._tcp.local,9F1D6780E10D@Kueche._raop._tcp.local,jw-pi01.local,..."
in filtered_mdns.pcap. tshark -V on frame 2 shows the A record owner is
jw-pi01.local (192.168.7.5); frame 84 shows Wohnzimmer.local (192.168.7.12).
"""

from oida.pcap.mdns import MDNSPassiveListener
from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

FILTERED_MDNS = FIXTURES_ROOT / "mdns" / "filtered_mdns.pcap"


@requires_pyshark
def test_device_names_are_the_a_record_owner():
    _skip_unless_exists(FILTERED_MDNS)
    result = PcapScanner(str(FILTERED_MDNS), args={"protocols": "mdns"}).run_scan()
    names = {ip: d.get("name") for d in result["devices"] for ip in d["ip_addresses"]}
    assert names["192.168.7.5"] == "jw-pi01.local"
    assert names["192.168.7.12"] == "Wohnzimmer.local"


@requires_pyshark
def test_records_carry_their_own_owner_name():
    _skip_unless_exists(FILTERED_MDNS)
    import pyshark

    listener = MDNSPassiveListener("lo")
    cap = pyshark.FileCapture(str(FILTERED_MDNS), use_ek=True, keep_packets=False)
    try:
        for packet in cap:
            listener.feed_packet(packet)
    finally:
        cap.close()

    records = {
        (ix.details["record_type"], ix.details["name"], ix.details["data"])
        for ix in listener.interactions
        if ix.details.get("record_type") in ("A", "AAAA", "PTR", "SRV")
    }
    assert ("A", "jw-pi01.local", "192.168.7.5") in records
    assert ("AAAA", "jw-pi01.local", "2003:50:aa1c:c600:ba27:ebff:fec9:1637") in records
    assert ("A", "Johannes-ei-Patt.local", "192.168.7.26") in records
    assert ("PTR", "_raop._tcp.local", "9F1D6780E10D@Küche._raop._tcp.local") in records
    assert ("PTR", "26.7.168.192.in-addr.arpa", "Johannes-ei-Patt.local") in records
    assert ("SRV", "9F1D6780E10D@Küche._raop._tcp.local", "jw-pi01.local:5000") in records
    assert not [r for r in records if "," in r[1] or "," in r[2]]
