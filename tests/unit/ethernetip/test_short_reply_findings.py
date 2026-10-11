"""No CIP Security / port findings from short "success" replies.

The cpppo-based ethernetip mock answers Get_Attribute_Single on classes it
does not implement with status Success and one 0x00 byte, for every
attribute. OIDA read that as "CIP Security NOT CONFIGURED (Factory
Default)" and as nine "Any/Undefined" ports (the port enumeration also read
the wrong attributes and fell back to class 0x47, the DLR object).
"""

import struct
from unittest.mock import MagicMock

from oida.protocols.ethernetip.mixins.cip_objects import CipObjectsMixin
from oida.protocols.ethernetip.mixins.cip_security import CipSecurityMixin


class _Device(CipSecurityMixin, CipObjectsMixin):
    def __init__(self, attrs=None, answer_everything_with=None):
        self.logger = MagicMock()
        self._attrs = attrs or {}
        self._everything = answer_everything_with

    def _read_cip_attribute(self, conn, class_id, instance, attr_id, route_path=None):
        if self._everything is not None:
            return self._everything
        return self._attrs.get((class_id, instance, attr_id))


def _short_string(text):
    return bytes([len(text)]) + text.encode()


def test_one_byte_everything_stack_reports_no_cip_security_object():
    dev = _Device(answer_everything_with=b"\x00")
    assert dev._dump_cip_security_object(conn=object()) is None
    assert dev._dump_eip_security_object(conn=object()) is None


def test_one_byte_everything_stack_reports_no_ports():
    dev = _Device(answer_everything_with=b"\x00")
    assert dev._enumerate_ports(conn=object()) == []


def test_real_factory_default_device_is_still_reported():
    attrs = {
        (0x5D, 1, 1): b"\x00",  # state: Factory Default
        (0x5D, 1, 2): struct.pack("<H", 0x0001),  # profiles UINT
        (0x5D, 1, 3): b"\x00",
    }
    info = _Device(attrs)._dump_cip_security_object(conn=object())
    assert info["accessible"] is True
    assert info["state"] == "Factory Default"
    assert info["profiles"] == ["EtherNet/IP Confidentiality"]


def test_eip_capability_flags_read_as_dword():
    attrs = {
        (0x5E, 1, 1): b"\x01",
        (0x5E, 1, 2): struct.pack("<I", 0x0000_0011),  # TLS 1.2 + Certificates
    }
    info = _Device(attrs)._dump_eip_security_object(conn=object())
    assert info["capabilities_raw"] == 0x11
    assert info["capabilities"] == ["TLS 1.2", "Certificates"]


def test_ports_read_from_spec_attributes():
    attrs = {
        (0xF4, 1, 1): struct.pack("<H", 4),  # Port Type: EtherNet/IP
        (0xF4, 1, 2): struct.pack("<H", 2),  # Port Number
        (0xF4, 1, 4): _short_string("A"),  # Port Name
        (0xF4, 2, 1): struct.pack("<H", 1),  # Backplane
        (0xF4, 2, 2): struct.pack("<H", 1),
    }
    ports = _Device(attrs)._enumerate_ports(conn=object())
    assert [(p["instance"], p["type"], p.get("port_number"), p.get("name")) for p in ports] == [
        (1, "EtherNet/IP", 2, "A"),
        (2, "Backplane", 1, None),
    ]
