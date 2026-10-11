"""OPC DA reads opnum/packet type from DCERPC and the HRESULT from dcom.hresult.

The listener read ``dcom.opnum`` and ``dcom.resp_hresult``, neither of which
exists (``tshark -G fields``: ``dcerpc.opnum``, ``dcerpc.pkt_type``,
``dcom.hresult``). So no operation was ever resolved, writes were never
counted, and every response was tagged a request with the server as client.
Packets here carry exactly the real tshark field layout.
"""

from types import SimpleNamespace as NS

from oida.pcap.opcda import OPCDAPassiveListener

_SYNCIO_IID = "39c13a52-011e-11d0-9675-0020afd8adb3"  # IOPCSyncIO
CLIENT, SERVER = "10.0.0.1", "10.0.0.2"


def _pkt(src, dst, sport, dport, dcom, dcerpc):
    return NS(
        ip=NS(src=src, dst=dst),
        tcp=NS(srcport=str(sport), dstport=str(dport), stream="0"),
        dcom=NS(**dcom),
        dcerpc=NS(**dcerpc),
    )


def test_write_counted_once_and_response_tagged_response():
    listener = OPCDAPassiveListener(interface="lo", timeout=1)
    # Client on a lower port than the dynamic DCOM server port, so only the
    # DCERPC packet type (not the lower-port heuristic) gets the roles right.
    listener.process_packet(
        _pkt(
            CLIENT,
            SERVER,
            1050,
            49152,
            {"iid": _SYNCIO_IID, "ipid": "aa"},
            {"opnum": "1", "pkt_type": "0"},
        )
    )
    listener.process_packet(
        _pkt(
            SERVER,
            CLIENT,
            49152,
            1050,
            {"iid": _SYNCIO_IID, "ipid": "aa", "hresult": "0x00000000"},
            {"opnum": "1", "pkt_type": "2"},
        )
    )

    req, rsp = listener.interactions
    assert (req.direction, req.operation) == ("request", "IOPCSyncIO::Write")
    assert (rsp.direction, rsp.details.get("hresult")) == ("response", 0)
    assert list(listener.sessions) == [(CLIENT, SERVER)]
    assert listener.sessions[(CLIENT, SERVER)].write_count == 1
