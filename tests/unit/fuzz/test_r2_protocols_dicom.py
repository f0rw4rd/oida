"""Regression tests: round-2 review findings for dicom.py.

1. DICOM_CStore_UID_Traversal computed elem_hdr / Command Group Length /
   PDV length / PDU length once, for the default 22-byte traversal UID, as
   Static bytes. Every fuzz_values variant of a different length (the
   Windows-style and deep-traversal variants are 27/28 bytes) then rendered
   with a declared UID-element length that did not match the actual bytes
   that followed, so a real server reading the element by its declared
   length either truncated the payload or read past it into the next
   element. Fix: the length fields are now boofuzz Size blocks bound to the
   content they cover, so they track each mutation's actual rendered length.

2. The C-STORE command set built for this case never included (0000,0800)
   CommandDataSetType, and the association it rides on negotiated only the
   Verification SOP Class while the command set's AffectedSOPClassUID named
   a different SOP class. A conformant DIMSE command-set parser (confirmed
   against pynetdicom, which raises AttributeError on a missing
   CommandDataSetType) rejects/aborts the message before
   AffectedSOPInstanceUID -- the traversal payload -- is ever used to build
   a destination file path. Fix: negotiate a Storage SOP Class
   (_assoc_rq_pdu_storage) matching the command set's AffectedSOPClassUID,
   and add CommandDataSetType=0x0101 (no data set follows, matching the
   fact that no data-set PDV is sent).
"""

import struct

from boofuzz.mutation_context import MutationContext
from pydicom.filereader import read_dataset
import io

from oida.fuzz.protocols.dicom import STORAGE_SOP, DICOMFuzzer


def _fuzzer():
    f = DICOMFuzzer.__new__(DICOMFuzzer)
    f.called_ae = DICOMFuzzer.called_ae
    f.calling_ae = DICOMFuzzer.calling_ae
    return f


def _uid_tag_declared_len_and_value(data: bytes):
    """Locate the (0000,1000) AffectedSOPInstanceUID element from the tail.

    The element is the last thing rendered in this Request, so searching
    from the end finds the real occurrence even though the association
    PDU ahead of it can contain the same 4 bytes by coincidence (inside a
    UID string).
    """
    tag = struct.pack("<HH", 0x0000, 0x1000)
    i = data.rfind(tag)
    assert i != -1
    (declared_len,) = struct.unpack("<I", data[i + 4 : i + 8])
    value = data[i + 8 :]
    return declared_len, value


def test_traversal_variants_render_with_matching_declared_length():
    """Every fuzz_values variant's UID-element length must match its bytes.

    Red before the fix: elem_hdr/pdv/pdu lengths were Static, computed once
    for the 22-byte default UID. Rendering the 27-byte
    '..\\\\..\\\\..\\\\..\\\\windows\\\\win.ini' variant declared a length of 22,
    not 27 -- confirmed by reverting the length fields to Static(len(default
    _uid)-sized values) and observing this assertion fail before the fix was
    applied.
    """
    req = _fuzzer()._build_cstore_uid_traversal()

    fld = None
    for child in req.walk():
        if getattr(child, "name", None) == "affected_sop_instance_uid":
            fld = child
            break
    assert fld is not None

    checked = 0
    for mutation in fld.get_mutations():
        m = mutation[0]
        value = m.value
        if callable(value) or not isinstance(value, (bytes, bytearray)):
            continue
        ctx = MutationContext(mutations={fld.qualified_name: m})
        data = req.render(mutation_context=ctx)
        declared_len, tail = _uid_tag_declared_len_and_value(data)
        assert declared_len == len(bytes(value)), (
            f"UID element declared length {declared_len} does not match "
            f"the actual mutated value length {len(bytes(value))} for "
            f"{bytes(value)!r}"
        )
        assert tail == bytes(value)
        checked += 1

    assert checked > 0


def test_cstore_command_set_has_datasettype_and_matching_sop_class():
    """The command set must parse cleanly with a real DICOM command-set
    reader, and its AffectedSOPClassUID must match the SOP class the
    association negotiates.

    Red before the fix: CommandDataSetType (0000,0800) was absent, so
    pynetdicom's own DIMSE decoder (dimse_messages.py) raises
    AttributeError on ``command_set.CommandDataSetType`` before the
    traversal UID is ever read -- reproduced directly against pynetdicom
    3.0.4's storescp (see the round-2 verifier's repro). The association
    also negotiated only the Verification SOP Class while the command set
    named a different class, which a conformant SCP would also reject.
    """
    f = _fuzzer()
    req = f._build_cstore_uid_traversal()
    data = req.render()

    # Association negotiates the SAME Storage SOP Class the command set uses.
    assert STORAGE_SOP in data

    assert data[0] == 0x01
    (assoc_len,) = struct.unpack(">I", data[2:6])
    pdata = data[6 + assoc_len :]
    assert pdata[0] == 0x04
    (pdv_len,) = struct.unpack(">I", pdata[6:10])
    cmd_bytes = pdata[12 : 12 + (pdv_len - 2)]

    ds = read_dataset(io.BytesIO(cmd_bytes), is_implicit_VR=True, is_little_endian=True)
    # This attribute access is exactly what pynetdicom's DIMSE decoder does;
    # it raised AttributeError before the fix.
    assert ds.CommandDataSetType == 0x0101
    assert bytes(ds.AffectedSOPClassUID.encode()) == STORAGE_SOP
    assert ds.AffectedSOPInstanceUID == "../../../../etc/passwd"
    assert ds.CommandGroupLength == len(cmd_bytes) - 12  # group length excludes itself
