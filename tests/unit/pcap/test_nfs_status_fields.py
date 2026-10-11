"""NFS reply status comes from the per-version tshark status fields.

The listener read "nfsstat3", which no tshark dissector emits (``tshark -G
fields`` has nfs.status2, nfs.status3, nfs.nfsstat4 and the generic
nfs.status), so a reply carrying only the version-specific field lost its
status. A layer with just that field must still resolve it.
"""

from types import SimpleNamespace

import pytest

from oida.pcap.nfs import NFSPassiveListener


def _reply(**nfs_fields):
    return SimpleNamespace(
        ip=SimpleNamespace(src="10.0.0.2", dst="10.0.0.1"),
        udp=SimpleNamespace(srcport="2049", dstport="800", stream="0"),
        rpc=SimpleNamespace(msgtyp="1"),
        nfs=SimpleNamespace(**nfs_fields),
    )


@pytest.mark.parametrize(
    "fields, version, proc",
    [
        ({"procedure_v2": "4", "status2": "2"}, "v2", "LOOKUP"),
        ({"procedure_v3": "3", "status3": "2"}, "v3", "LOOKUP"),
        ({"procedure_v4": "1", "opcode": "15", "nfsstat4": "2"}, "v4", "LOOKUP"),
    ],
)
def test_version_specific_status_field_is_read(fields, version, proc):
    listener = NFSPassiveListener(interface="lo", timeout=1)
    listener.process_packet(_reply(**fields))

    (ix,) = listener.interactions
    assert ix.details["version"] == version
    assert ix.details["procedure_name"] == proc
    assert ix.details["status"] == "2"
    assert ix.details["status_name"] == "NOENT"
