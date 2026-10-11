"""MTConnectScanner unit tests - XML walkers, DTD guard, size/count caps.

All tests run against inline XML documents (the walker methods take a parsed
root); nothing here touches the network.
"""

import xml.etree.ElementTree as ET

import pytest

from oida.protocols.mtconnect.scanner import (
    MAX_OBSERVATIONS,
    MTConnectScanner,
    guard_dtd,
    observation_type,
)

# Spec-shaped documents (MTConnectDevices/Streams_2.0.xsd), trimmed from the
# standard's mill example: Device-level DataItems precede <Components>,
# observations are PascalCase with dataItemId/timestamp/sequence, and
# Conditions carry their DataItem type in @type.
PROBE_XML = """<?xml version="1.0" encoding="UTF-8"?>
<MTConnectDevices xmlns="urn:mtconnect.org:MTConnectDevices:2.0">
  <Header creationTime="2026-10-05T12:00:00Z" assetCount="2" assetBufferSize="1024"
          bufferSize="131072" instanceId="1730000000" sender="mock-agent"
          version="2.0.0.1"/>
  <Devices>
    <Device id="dev1" name="Big Mill 3-axis" uuid="000-001">
      <DataItems>
        <DataItem id="d0_avail" type="AVAILABILITY" category="EVENT"/>
        <DataItem id="d0_asset" type="ASSET_CHANGED" category="EVENT"/>
      </DataItems>
      <Components>
        <Controller id="controller">
          <DataItems>
            <DataItem id="avail" type="AVAILABILITY" category="EVENT"/>
            <DataItem id="exec" type="EXECUTION" category="EVENT"/>
            <DataItem id="prog" type="PROGRAM" category="EVENT"/>
          </DataItems>
          <Components>
            <Linear id="x">
              <DataItems>
                <DataItem id="xpos" type="POSITION" category="SAMPLE" units="MILLIMETER"/>
              </DataItems>
            </Linear>
          </Components>
        </Controller>
      </Components>
    </Device>
  </Devices>
</MTConnectDevices>
"""

TS = 'timestamp="2026-10-05T12:00:00Z"'
CURRENT_XML = f"""<?xml version="1.0" encoding="UTF-8"?>
<MTConnectStreams xmlns="urn:mtconnect.org:MTConnectStreams:2.0">
  <Header creationTime="2026-10-05T12:00:00Z" bufferSize="131072" nextSequence="21"
          firstSequence="1" lastSequence="20" instanceId="1730000000"
          sender="mock-agent" version="2.0.0.1"/>
  <Streams>
    <DeviceStream name="Big Mill 3-axis" uuid="000-001">
      <ComponentStream component="Device" componentId="dev1" name="Big Mill 3-axis">
        <Events>
          <Availability dataItemId="d0_avail" {TS} sequence="13">AVAILABLE</Availability>
        </Events>
      </ComponentStream>
      <ComponentStream component="Controller" componentId="controller">
        <Events>
          <Execution dataItemId="exec" {TS} sequence="19">ACTIVE</Execution>
          <ControllerMode dataItemId="mode" {TS} sequence="18">AUTOMATIC</ControllerMode>
          <Program dataItemId="prog" {TS} sequence="17">part-0421.nc</Program>
        </Events>
        <Condition>
          <Normal dataItemId="logic" type="LOGIC_PROGRAM" {TS} sequence="15"/>
          <Fault dataItemId="sys" type="SYSTEM" nativeCode="2001" {TS} sequence="14">Hydraulic pressure low</Fault>
        </Condition>
      </ComponentStream>
      <ComponentStream component="Rotary" componentId="c" name="C">
        <Samples>
          <SpindleSpeed dataItemId="spindle_speed" {TS} sequence="16">12450.0</SpindleSpeed>
        </Samples>
      </ComponentStream>
    </DeviceStream>
  </Streams>
</MTConnectStreams>
"""

ASSETS_XML = """<?xml version="1.0" encoding="UTF-8"?>
<MTConnectAssets xmlns="urn:mtconnect.org:MTConnectAssets:2.0">
  <Header creationTime="2026-10-05T12:00:00Z" assetCount="2" assetBufferSize="1024"
          instanceId="1730000000" sender="mock-agent" version="2.0.0.1"/>
  <Assets>
    <CuttingTool assetId="F00-ABC-123" timestamp="2026-10-05T11:00:00Z"/>
    <CuttingTool assetId="T12-DEF-456" timestamp="2026-10-05T11:30:00Z"/>
  </Assets>
</MTConnectAssets>
"""


def _scanner() -> MTConnectScanner:
    s = MTConnectScanner({"rhost": "127.0.0.1", "rport": 5000})
    s.configure("127.0.0.1", 5000, use_tls=False)
    return s


class TestGuardDtd:
    def test_clean_document_passes(self):
        # Returns None on clean input - assert that explicitly (no-raise alone
        # reads as a no-assert test to the quality gate).
        assert guard_dtd(PROBE_XML, "test") is None

    def test_doctype_refused(self):
        with pytest.raises(ValueError, match="DTD"):
            guard_dtd('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x "y">]><a/>', "test")

    def test_case_insensitive(self):
        with pytest.raises(ValueError):
            guard_dtd("<!DocType a><b/>", "test")

    def test_guard_is_prefix_scoped(self):
        # Only the first 4096 chars are inspected; a DTD past that is caught
        # by the whole-body second call in _http_get, not the head check.
        assert guard_dtd("<a>" + "x" * 5000 + "<!doctype b>", "test") is None


class TestProbeWalker:
    def test_device_and_components(self):
        scanner = _scanner()
        # probe() fetches; test the walker via the public path by monkeypatching
        # _http_get - keeps the walker logic under test without sockets.
        scanner._http_get = lambda path, expected, query="": ET.fromstring(PROBE_XML)  # type: ignore[method-assign]
        result = scanner.probe()
        assert result["device_count"] == 1
        dev = result["devices"][0]
        assert dev["name"] == "Big Mill 3-axis"
        assert dev["uuid"] == "000-001"
        # Controller and its nested Linear both carry direct DataItems
        # containers; the Device's own DataItems are reported on the device.
        assert dev["component_count"] == 2

    def test_device_level_dataitems(self):
        # DeviceType extends ComponentType: DataItems may sit directly on the
        # Device (MTConnectDevices_2.0.xsd). They must not be dropped.
        scanner = _scanner()
        scanner._http_get = lambda path, expected, query="": ET.fromstring(PROBE_XML)  # type: ignore[method-assign]
        dev = scanner.probe()["devices"][0]
        assert [(d["id"], d["type"]) for d in dev["data_items"]] == [
            ("d0_avail", "AVAILABILITY"),
            ("d0_asset", "ASSET_CHANGED"),
        ]
        # ...and not double-counted into a component
        all_comp_ids = {di["id"] for c in dev["components"] for di in c["data_items"]}
        assert "d0_avail" not in all_comp_ids

    def test_dataitems_direct_children_only(self):
        scanner = _scanner()
        scanner._http_get = lambda path, expected, query="": ET.fromstring(PROBE_XML)  # type: ignore[method-assign]
        result = scanner.probe()
        controller = [
            c for c in result["devices"][0]["components"] if c["component"] == "Controller"
        ][0]
        # Controller owns 3 items; the nested Linear's xpos must NOT be here
        ids = {di["id"] for di in controller["data_items"]}
        assert ids == {"avail", "exec", "prog"}
        linear = [c for c in result["devices"][0]["components"] if c["component"] == "Linear"][0]
        assert {di["id"] for di in linear["data_items"]} == {"xpos"}


class TestObservations:
    def test_current_observations_attributed_to_device(self):
        scanner = _scanner()
        root = ET.fromstring(CURRENT_XML)
        obs = scanner._observations(root)
        assert len(obs) == 7
        by_type = {o["type"]: o for o in obs}
        assert by_type["AVAILABILITY"]["value"] == "AVAILABLE"
        assert by_type["SPINDLE_SPEED"]["value"] == "12450.0"
        assert by_type["SPINDLE_SPEED"]["category"] == "SAMPLE"
        assert by_type["PROGRAM"]["value"] == "part-0421.nc"
        assert all(o["device"] == "Big Mill 3-axis" for o in obs)

    def test_pascalcase_elements_map_to_dataitem_types(self):
        obs = _scanner()._observations(ET.fromstring(CURRENT_XML))
        mode = next(o for o in obs if o["data_item_id"] == "mode")
        assert mode["type"] == "CONTROLLER_MODE"
        assert mode["timestamp"] == "2026-10-05T12:00:00Z"
        assert mode["sequence"] == "18"
        assert mode["component"] == "Controller"

    def test_condition_type_from_attribute(self):
        # Condition elements are named for their state; the DataItem type is
        # @type. Reporting the state as the type was the old bug.
        obs = _scanner()._observations(ET.fromstring(CURRENT_XML))
        conds = {o["data_item_id"]: o for o in obs if o["category"] == "CONDITION"}
        assert conds["sys"]["type"] == "SYSTEM"
        assert conds["sys"]["condition_state"] == "FAULT"
        assert conds["sys"]["value"] == "Hydraulic pressure low"
        assert conds["logic"]["type"] == "LOGIC_PROGRAM"
        assert conds["logic"]["condition_state"] == "NORMAL"

    @pytest.mark.parametrize(
        "element,dtype",
        [
            ("ControllerMode", "CONTROLLER_MODE"),
            ("SpindleSpeed", "SPINDLE_SPEED"),
            ("PathFeedrateOverride", "PATH_FEEDRATE_OVERRIDE"),
            ("PositionTimeSeries", "POSITION"),
            ("Availability", "AVAILABILITY"),
        ],
    )
    def test_observation_type(self, element, dtype):
        assert observation_type(element) == dtype

    def test_stream_header(self):
        header = MTConnectScanner.stream_header(ET.fromstring(CURRENT_XML))
        assert header["next_sequence"] == "21"
        assert header["first_sequence"] == "1"
        assert header["last_sequence"] == "20"
        assert header["sender"] == "mock-agent"
        assert header["instance_id"] == "1730000000"

    def test_observation_cap(self):
        big = CURRENT_XML.replace(
            "</Events>",
            "".join(
                f'<Line dataItemId="line{i}" sequence="{100 + i}">{i}</Line>'
                for i in range(MAX_OBSERVATIONS + 50)
            )
            + "</Events>",
        )
        obs = _scanner()._observations(ET.fromstring(big))
        assert len(obs) == MAX_OBSERVATIONS

    def test_production_summary(self):
        scanner = _scanner()
        obs = scanner._observations(ET.fromstring(CURRENT_XML))
        summary = scanner.production_summary(obs)
        assert summary["availability"] == "AVAILABLE"
        assert summary["execution"] == "ACTIVE"
        assert summary["controller_mode"] == "AUTOMATIC"
        assert summary["program"] == "part-0421.nc"


class TestAssetsWalker:
    def test_assets(self):
        scanner = _scanner()
        scanner._http_get = lambda path, expected, query="": ET.fromstring(ASSETS_XML)  # type: ignore[method-assign]
        result = scanner.assets()
        assert result["asset_count"] == 2
        assert result["assets"][0]["asset_id"] == "F00-ABC-123"


class TestSampleClamp:
    def test_count_clamped(self, monkeypatch):
        scanner = _scanner()
        calls = {}

        def fake_get(path, expected, query=""):
            calls["query"] = query
            return ET.fromstring(CURRENT_XML)

        scanner._http_get = fake_get  # type: ignore[method-assign]
        scanner.sample(99999)
        assert calls["query"] == "count=500"
        scanner.sample(0)
        assert calls["query"] == "count=1"


class TestScannerMetadata:
    def test_protocol_name_and_port(self):
        s = _scanner()
        assert s.get_protocol_name() == "mtconnect"
        assert s.get_default_port() == 5000

    def test_configure_tls(self):
        s = MTConnectScanner({"rhost": "example.com"})
        s.configure("example.com", 443, use_tls=True)
        assert s.base_url == "https://example.com:443"
