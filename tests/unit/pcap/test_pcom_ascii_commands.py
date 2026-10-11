"""PCOM ASCII: command codes tshark leaves in pcomascii.command, unit ID decode.

tshark fills ``pcomascii.command_code`` only for commands its dissector
knows; Run/Stop/Reset/Init/Upload/Download and SD/RD arrive as the whole text
in ``pcomascii.command`` ("RU", "SD000001"). The listener ignored that field,
so those showed as a bare "ASCII" with no write or control flag. The unit ID
"01" is exposed as the FT_UINT16 0x3031 and was reported as 12337.

Fixture (tshark): 16 requests from 10.0.0.5 to 10.0.0.9:20256, unit "01";
writes SW SB SF SD + ST RU RST INI UP DP = 10, control ST RU RST INI UP DP = 6.
"""

from oida.pcap.pcom import PCOMPassiveListener
from oida.protocols.pcap.scanner import PcapScanner

from tests.unit.pcap.conftest import FIXTURES_ROOT, _skip_unless_exists, requires_pyshark

PCAP = FIXTURES_ROOT / "pcom" / "oida_pcom_ascii_commands.pcap"


@requires_pyshark
def test_commands_without_command_code_are_classified(capsys):
    _skip_unless_exists(PCAP)
    PcapScanner(str(PCAP), args={"protocols": "pcom"}).run_scan()
    out = capsys.readouterr().out
    # Was "3 writes, 0 control - ASCII 8, ...".
    assert "PCOM: 16 interactions (16 req, 1 client -> 1 server) - 10 writes, 6 control" in out
    assert "ASCII 8" not in out


@requires_pyshark
def test_ascii_unit_id_is_decoded():
    import pyshark

    _skip_unless_exists(PCAP)
    listener = PCOMPassiveListener(interface="lo", timeout=1)
    cap = pyshark.FileCapture(
        str(PCAP), display_filter=PCOMPassiveListener.DISPLAY_FILTER, use_ek=True
    )
    try:
        for packet in cap:
            listener.process_packet(packet)
    finally:
        cap.close()
    assert {ix.details.get("unit_id") for ix in listener.interactions} == {1}
