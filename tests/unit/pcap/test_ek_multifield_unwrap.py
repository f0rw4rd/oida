"""Regression tests for EK-mode EkMultiField repr leakage (#66).

In tshark EK (``-T ek``) mode, fields with subfields come back from pyshark
as ``EkMultiField`` wrapper objects, not scalars. ``str()`` on the wrapper
falls back to its repr, so listeners that read fields with a bare
``getattr(layer, ...)`` and format them render debug reprs into the message
summary instead of real values:

    i=<EkMultiField numeric: [0, 0, 85, 0]>
    <EkMultiField string: the.answer>

The unwrap mechanism is ``PySharkListenerBase._resolve_value()`` (detects the
wrapper via its ``value`` + ``_containing_layer`` slots and returns
``.value``). These tests cover the three sites the fix routed through it:

- opcua ``_extract_node_ids``  (nodeid_nsindex / nodeid_string / nodeid_numeric)
- pgsql ``_extract_startup_params`` (parameter_name / parameter_value)
- goose ``_extract_structure_counts`` (goose.structure list elements)
"""

from __future__ import annotations

from typing import Any, List

from oida.pcap.goose import GOOSEPassiveListener
from oida.pcap.opcua import OPCUAPassiveListener
from oida.pcap.pgsql import PostgreSQLPassiveListener


class _FakeEkMultiField:
    """Minimal stand-in for pyshark's EK-mode EkMultiField wrapper.

    Mirrors the two slots ``_resolve_value()`` probes (``value`` and
    ``_containing_layer``) and the ``str()``-falls-back-to-repr behavior that
    produced the leaked reprs.
    """

    def __init__(self, value: Any):
        self.value = value
        self._containing_layer = "opcua"  # slot probed by _resolve_value()

    def __repr__(self) -> str:
        return f"<EkMultiField: {self.value!r}>"


class TestOpcUaNodeIdExtraction:
    """OPC UA node IDs must render as i=N / s=..., never as wrapper reprs."""

    def test_numeric_nodeid_renders_value(self):
        # Repr payload straight from the issue: i=85 (References) is the
        # real nodeid list [0, 0, 85, 0] hidden inside the wrapper.
        layer = type(
            "Layer",
            (),
            {
                "nodeid_nsindex": _FakeEkMultiField([0, 0, 0, 0]),
                "nodeid_string": None,
                "nodeid_numeric": _FakeEkMultiField([0, 0, 85, 0]),
            },
        )()
        out = OPCUAPassiveListener(interface="lo", timeout=1)._extract_node_ids(layer)

        assert "i=85" in out, f"expected i=85 in {out!r}"
        assert "EkMultiField" not in out, f"wrapper repr leaked into {out!r}"

    def test_string_nodeid_renders_value(self):
        layer = type(
            "Layer",
            (),
            {
                "nodeid_nsindex": _FakeEkMultiField([1]),
                "nodeid_string": _FakeEkMultiField("the.answer"),
                "nodeid_numeric": None,
            },
        )()
        out = OPCUAPassiveListener(interface="lo", timeout=1)._extract_node_ids(layer)

        assert "the.answer" in out, f"got {out!r}"
        assert "EkMultiField" not in out, f"wrapper repr leaked into {out!r}"

    def test_nsindex_with_nonzero_ns(self):
        layer = type(
            "Layer",
            (),
            {
                "nodeid_nsindex": _FakeEkMultiField([2]),
                "nodeid_string": _FakeEkMultiField("ServerStatus"),
                "nodeid_numeric": None,
            },
        )()
        out = OPCUAPassiveListener(interface="io", timeout=1)._extract_node_ids(layer)

        assert "ns=2;s=ServerStatus" in out, f"got {out!r}"
        assert "EkMultiField" not in out, f"wrapper repr leaked into {out!r}"

    def test_plain_scalars_still_work(self):
        # Control: PDML-ish plain scalars must behave exactly as before.
        layer = type(
            "Layer",
            (),
            {
                "nodeid_nsindex": None,
                "nodeid_numeric": 2253,
                "nodeid_string": None,
            },
        )()
        out = OPCUAPassiveListener(interface="lo", timeout=1)._extract_node_ids(layer)

        assert "i=2253" in out, f"got {out!r}"

    def test_nsindex_scalar_wrapper(self):
        # nodeid_nsindex as a wrapped scalar (single occurrence) must yield
        # an int-able value, not fall through to ns=0 for a non-empty read.
        layer = type(
            "Layer",
            (),
            {
                "nodeid_nsindex": _FakeEkMultiField(3),
                "nodeid_string": _FakeEkMultiField(["Demo.Static.Scalar.Double"]),
                "nodeid_numeric": None,
            },
        )()
        out = OPCUAPassiveListener(interface="lo", timeout=1)._extract_node_ids(layer)

        assert "ns=3;s=Demo.Static.Scalar.Double" in out, f"got {out!r}"


class TestPgsqlStartupParams:
    """Startup-message parameters must be real name/value strings."""

    def test_wrapped_lists_unwrap(self):
        layer = type(
            "Layer",
            (),
            {
                "parameter_name": _FakeEkMultiField(["user", "database"]),
                "parameter_value": _FakeEkMultiField(["operator", "scada"]),
            },
        )()
        params = PostgreSQLPassiveListener(interface="lo", timeout=1)._extract_startup_params(layer)

        assert params == {"user": "operator", "database": "scada"}, f"got {params!r}"

    def test_list_elements_unwrap(self):
        # List whose elements are themselves wrappers (nested EkMultiField).
        layer = type(
            "Layer",
            (),
            {
                "parameter_name": [
                    _FakeEkMultiField("user"),
                    _FakeEkMultiField("application_name"),
                ],
                "parameter_value": [
                    _FakeEkMultiField("plc"),
                    _FakeEkMultiField("oida-scada"),
                ],
            },
        )()
        params = PostgreSQLPassiveListener(interface="lo", timeout=1)._extract_startup_params(layer)

        assert params == {"user": "plc", "application_name": "oida-scada"}, f"got {params!r}"
        assert not any("EkMultiField" in k or "EkMultiField" in v for k, v in params.items())

    def test_plain_strings_still_work(self):
        layer = type(
            "Layer",
            (),
            {"parameter_name": "user", "parameter_value": "operator"},
        )()
        params = PostgreSQLPassiveListener(interface="lo", timeout=1)._extract_startup_params(layer)

        assert params == {"user": "operator"}, f"got {params!r}"


class TestGooseStructureCounts:
    """GOOSE structure counts must be ints, not wrapper reprs parsed to 0."""

    def test_wrapped_list_unwraps(self):
        layer = type("Layer", (), {"structure": _FakeEkMultiField([1, 2, 3])})()
        counts = GOOSEPassiveListener(interface="lo", timeout=1)._extract_structure_counts(layer)

        assert counts == [1, 2, 3], f"got {counts!r}"

    def test_list_of_wrappers_unwraps(self):
        layer = type(
            "Layer",
            (),
            {"structure": [_FakeEkMultiField(1), _FakeEkMultiField(4)]},
        )()
        counts = GOOSEPassiveListener(interface="lo", timeout=1)._extract_structure_counts(layer)

        assert counts == [1, 4], f"got {counts!r}"

    def test_plain_list_still_works(self):
        layer = type("Layer", (), {"structure": [5, 6]})()
        counts = GOOSEPassiveListener(interface="lo", timeout=1)._extract_structure_counts(layer)

        assert counts == [5, 6], f"got {counts!r}"


def test_resolve_value_unwraps_wrapper_only():
    """Sanity: the discriminator only fires on the two-slot signature."""
    from oida.pcap.pyshark_base import PySharkListenerBase

    class _HasValueOnly:
        value = "not-a-wrapper"

    class _PlainString(str):
        pass

    assert PySharkListenerBase._resolve_value(_FakeEkMultiField("x")) == "x"
    assert PySharkListenerBase._resolve_value(None) is None
    assert PySharkListenerBase._resolve_value(_HasValueOnly()).value == "not-a-wrapper"
    assert isinstance(PySharkListenerBase._resolve_value(_PlainString("s")), str)


def _covered_fields() -> List[str]:
    """Fields asserted by this module (documentation of coverage)."""
    return [
        "opcua.nodeid_nsindex",
        "opcua.nodeid_string",
        "opcua.nodeid_numeric",
        "pgsql.parameter_name",
        "pgsql.parameter_value",
        "goose.structure",
    ]
