#!/usr/bin/env python3
"""
Mock MTConnect Agent for OIDA testing

Serves the four REST documents a real agent (cppagent-style) offers:
- /probe   MTConnectDevices: devices, components, data items
- /current MTConnectStreams: latest value of every data item
- /sample  MTConnectStreams: observation history (?count=N)
- /assets  MTConnectAssets: cutting tools

Document shapes follow the MTConnect 2.0 schemas
(schemas.mtconnect.org MTConnectDevices/Streams/Assets/Error_2.0.xsd):
- Headers carry every required attribute (creationTime, sender,
  instanceId, version, bufferSize; Devices adds assetBufferSize and
  assetCount; Streams adds next/first/lastSequence, computed from the
  sequences actually emitted).
- A Device carries its own <DataItems> (AVAILABILITY, ASSET_CHANGED)
  before one <Components> container; DeviceType extends ComponentType.
- Streams > DeviceStream > ComponentStream(component, componentId) >
  at most one Samples / Events / Condition container each.
- Samples and Events are PascalCase elements named after the DataItem
  type (ControllerMode for CONTROLLER_MODE) with dataItemId, timestamp
  and a document-unique sequence. Conditions are Normal/Warning/Fault/
  Unavailable elements carrying the DataItem type in @type.
- Errors are MTConnectError documents with Errors/Error@errorCode.

Pure stdlib, no auth (which is the finding the scanner reports: the
MTConnect spec has no authentication at all).

MTCONNECT_FLAVOR selects the device model (default "simple"):
  simple   one mill, every component directly under the Device. Unknown
           paths get a plain-text 404 (a non-MTConnect error body).
  rich     TWO devices; recursively nested <Components> (Axes with
           Linear/Rotary children, Systems with Electric/Hydraulic), a
           Composition, a Fault condition. Unknown paths get an
           MTConnectError NO_DEVICE 404.
"""

import os
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse
from xml.sax.saxutils import escape, quoteattr

SCHEMA_VERSION = "2.0"
AGENT_VERSION = "2.0.0.1"
INSTANCE_ID = 1730000000
SENDER = "mock-agent"
BUFFER_SIZE = 131072
ASSET_BUFFER_SIZE = 1024
HOST_PORT = ("0.0.0.0", int(os.environ.get("MTCONNECT_PORT", "5000")))
FLAVOR = os.environ.get("MTCONNECT_FLAVOR", "simple")


def _ts(offset: float = 0.0) -> str:
    return (
        datetime.fromtimestamp(time.time() - offset, tz=timezone.utc)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


# Fixed at start-up: the device model never changes while the agent runs.
MODEL_CHANGE_TIME = _ts(7200)


def pascal(data_item_type: str) -> str:
    """CONTROLLER_MODE -> ControllerMode (Streams observation element name)."""
    return "".join(part.capitalize() for part in data_item_type.split("_"))


# --- device models ---------------------------------------------------------
#
# A component is (element, id, name, data_items, children). A data item is
# (id, type, category, units). Devices are components with a uuid, serial
# and manufacturer.


def _item(item_id, dtype, cat, units=""):
    return (item_id, dtype, cat, units)


SIMPLE_DEVICES = [
    {
        "id": "dev1",
        "name": "Big Mill 3-axis",
        "uuid": "000-001",
        "serial": "BM-2019-0042",
        "manufacturer": "BigTool",
        "items": [
            _item("avail", "AVAILABILITY", "EVENT"),
            _item("d0_asset", "ASSET_CHANGED", "EVENT"),
        ],
        "components": [
            (
                "Controller",
                "controller",
                "controller",
                [
                    _item("exec", "EXECUTION", "EVENT"),
                    _item("mode", "CONTROLLER_MODE", "EVENT"),
                    _item("prog", "PROGRAM", "EVENT"),
                    _item("line", "LINE_NUMBER", "EVENT"),
                    _item("message", "MESSAGE", "EVENT"),
                    _item("logic", "LOGIC_PROGRAM", "CONDITION"),
                ],
                [],
            ),
            (
                "Axes",
                "axes",
                "axes",
                [
                    _item("spindle_speed", "SPINDLE_SPEED", "SAMPLE", "REVOLUTION/MINUTE"),
                    _item("xpos", "POSITION", "SAMPLE", "MILLIMETER"),
                    _item("ypos", "POSITION", "SAMPLE", "MILLIMETER"),
                    _item("zpos", "POSITION", "SAMPLE", "MILLIMETER"),
                ],
                [],
            ),
            (
                "Systems",
                "systems",
                "systems",
                [
                    _item("power", "POWER_STATE", "EVENT"),
                    _item("system", "SYSTEM", "CONDITION"),
                ],
                [],
            ),
        ],
    }
]

RICH_DEVICES = [
    {
        "id": "mill1",
        "name": "Big Mill 3-axis",
        "uuid": "000-001",
        "serial": "BM-2019-0042",
        "manufacturer": "BigTool",
        "items": [_item("avail", "AVAILABILITY", "EVENT")],
        "components": [
            (
                "Axes",
                "axes",
                "axes",
                [_item("spindle_speed", "SPINDLE_SPEED", "SAMPLE", "REVOLUTION/MINUTE")],
                [
                    ("Linear", "x", "X", [_item("xpos", "POSITION", "SAMPLE", "MILLIMETER")], []),
                    ("Linear", "y", "Y", [_item("ypos", "POSITION", "SAMPLE", "MILLIMETER")], []),
                ],
            ),
            (
                "Controller",
                "controller",
                "controller",
                [
                    _item("exec", "EXECUTION", "EVENT"),
                    _item("prog", "PROGRAM", "EVENT"),
                ],
                [],
            ),
        ],
        "compositions": [("xcomp", "MOTOR")],
    },
    {
        "id": "lathe1",
        "name": "Turn Lathe 2-axis",
        "uuid": "000-002",
        "serial": "TL-2021-0007",
        "manufacturer": "BigTool",
        "items": [_item("t_avail", "AVAILABILITY", "EVENT")],
        "components": [
            (
                "Axes",
                "laxes",
                "axes",
                [],
                [
                    (
                        "Rotary",
                        "spindle",
                        "C",
                        [_item("t_spindle", "ROTARY_VELOCITY", "SAMPLE", "REVOLUTION/MINUTE")],
                        [],
                    ),
                    (
                        "Linear",
                        "lz",
                        "Z",
                        [_item("t_zpos", "POSITION", "SAMPLE", "MILLIMETER")],
                        [],
                    ),
                ],
            ),
            (
                "Controller",
                "lc",
                "controller",
                [
                    _item("t_exec", "EXECUTION", "EVENT"),
                    _item("t_mode", "CONTROLLER_MODE", "EVENT"),
                    _item("t_part", "PART_ID", "EVENT"),
                ],
                [],
            ),
            (
                "Systems",
                "lsys",
                "systems",
                [],
                [
                    (
                        "Electric",
                        "lelec",
                        "electric",
                        [_item("t_power", "POWER_STATE", "EVENT")],
                        [],
                    ),
                    (
                        "Hydraulic",
                        "lhyd",
                        "hydraulic",
                        [
                            _item("t_chuck", "CHUCK_STATE", "EVENT"),
                            _item("t_hyd", "SYSTEM", "CONDITION"),
                        ],
                        [],
                    ),
                ],
            ),
        ],
    },
]

# Latest values keyed by data-item id. Conditions are (state, text):
# state is the Streams element name (Normal/Warning/Fault/Unavailable).
CURRENT = {
    "avail": "AVAILABLE",
    "d0_asset": "F00-ABC-123",
    "exec": "ACTIVE",
    "mode": "AUTOMATIC",
    "prog": "part-0421.nc",
    "line": "341",
    "message": "UNAVAILABLE",
    "logic": ("Normal", ""),
    "spindle_speed": "12450.0",
    "xpos": "142.31",
    "ypos": "-18.7",
    "zpos": "83.05",
    "power": "ON",
    "system": ("Normal", ""),
    "t_avail": "AVAILABLE",
    "t_exec": "READY",
    "t_mode": "MANUAL",
    "t_part": "flange-0088",
    "t_spindle": "2200.0",
    "t_zpos": "-12.6",
    "t_power": "ON",
    "t_chuck": "OPEN",
    "t_hyd": ("Fault", "Hydraulic pressure low"),
}

ASSETS = [
    ("F00-ABC-123", "F00", "BM-T-0001", [("MINUTES", "37.5"), ("PART_COUNT", "142")], "3"),
    ("T12-DEF-456", "T12", "BM-T-0002", [("MINUTES", "112.0")], "12"),
]


def _devices():
    return RICH_DEVICES if FLAVOR == "rich" else SIMPLE_DEVICES


# --- Devices document ------------------------------------------------------


def _dataitems_xml(items, indent):
    if not items:
        return ""
    pad = " " * indent
    lines = [f"{pad}<DataItems>\n"]
    for item_id, dtype, cat, units in items:
        extra = f' units="{units}"' if units else ""
        lines.append(f'{pad}  <DataItem id="{item_id}" type="{dtype}" category="{cat}"{extra}/>\n')
    lines.append(f"{pad}</DataItems>\n")
    return "".join(lines)


def _components_xml(components, indent):
    if not components:
        return ""
    pad = " " * indent
    out = [f"{pad}<Components>\n"]
    for tag, cid, name, items, children in components:
        out.append(f'{pad}  <{tag} id="{cid}" name="{name}">\n')
        # ComponentType child order: DataItems, Components, Compositions.
        out.append(_dataitems_xml(items, indent + 4))
        out.append(_components_xml(children, indent + 4))
        out.append(f"{pad}  </{tag}>\n")
    out.append(f"{pad}</Components>\n")
    return "".join(out)


def probe_xml() -> str:
    devices = []
    for dev in _devices():
        comps = ""
        if dev.get("compositions"):
            comps = (
                "      <Compositions>\n"
                + "".join(
                    f'        <Composition id="{cid}" type="{ctype}"/>\n'
                    for cid, ctype in dev["compositions"]
                )
                + "      </Compositions>\n"
            )
        devices.append(
            f'    <Device id="{dev["id"]}" name="{dev["name"]}" uuid="{dev["uuid"]}">\n'
            "      <Description "
            f'manufacturer="{dev["manufacturer"]}" serialNumber="{dev["serial"]}"/>\n'
            + _dataitems_xml(dev["items"], 6)
            + _components_xml(dev["components"], 6)
            + comps
            + "    </Device>\n"
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<MTConnectDevices xmlns="urn:mtconnect.org:MTConnectDevices:{SCHEMA_VERSION}">\n'
        f'  <Header creationTime="{_ts()}" sender="{SENDER}" instanceId="{INSTANCE_ID}" '
        f'version="{AGENT_VERSION}" bufferSize="{BUFFER_SIZE}" '
        f'assetBufferSize="{ASSET_BUFFER_SIZE}" assetCount="{len(ASSETS)}" '
        f'deviceModelChangeTime="{MODEL_CHANGE_TIME}"/>\n'
        "  <Devices>\n" + "".join(devices) + "  </Devices>\n"
        "</MTConnectDevices>\n"
    )


# --- Streams documents -----------------------------------------------------


def _observation(item, seq, value, offset=0.0, indent=10):
    """One observation element; ``value`` is text or (condition state, text)."""
    item_id, dtype, cat, _units = item
    pad = " " * indent
    common = f'dataItemId="{item_id}" timestamp="{_ts(offset)}" sequence="{seq}"'
    if cat == "CONDITION":
        state, text = value
        if text:
            return f'{pad}<{state} {common} type="{dtype}">{escape(text)}</{state}>\n'
        return f'{pad}<{state} {common} type="{dtype}"/>\n'
    if dtype in ("ASSET_CHANGED", "ASSET_REMOVED"):
        common += ' assetType="CuttingTool"'
    tag = pascal(dtype)
    return f"{pad}<{tag} {common}>{escape(value)}</{tag}>\n"


def _walk(dev):
    """(component element, id, name, items) for the Device and every component."""
    yield ("Device", dev["id"], dev["name"], dev["items"])

    def rec(components):
        for tag, cid, name, items, children in components:
            yield (tag, cid, name, items)
            yield from rec(children)

    yield from rec(dev["components"])


def _component_stream(tag, cid, name, observations):
    """observations: list of (category, xml). Empty containers are omitted."""
    body = ""
    for container, cat in (("Samples", "SAMPLE"), ("Events", "EVENT"), ("Condition", "CONDITION")):
        elems = [xml for c, xml in observations if c == cat]
        if elems:
            body += f"        <{container}>\n" + "".join(elems) + f"        </{container}>\n"
    if not body:
        return ""
    return (
        f"      <ComponentStream component={quoteattr(tag)} componentId={quoteattr(cid)} "
        f"name={quoteattr(name)}>\n" + body + "      </ComponentStream>\n"
    )


def _streams_document(device_streams: str, first: int, last: int) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<MTConnectStreams xmlns="urn:mtconnect.org:MTConnectStreams:{SCHEMA_VERSION}">\n'
        f'  <Header creationTime="{_ts()}" sender="{SENDER}" instanceId="{INSTANCE_ID}" '
        f'version="{AGENT_VERSION}" bufferSize="{BUFFER_SIZE}" '
        f'nextSequence="{last + 1}" firstSequence="{first}" lastSequence="{last}" '
        f'deviceModelChangeTime="{MODEL_CHANGE_TIME}"/>\n'
        "  <Streams>\n" + device_streams + "  </Streams>\n"
        "</MTConnectStreams>\n"
    )


def current_xml() -> str:
    seq = 0
    streams = []
    for dev in _devices():
        comps = []
        for tag, cid, name, items in _walk(dev):
            obs = []
            for item in items:
                seq += 1
                obs.append((item[2], _observation(item, seq, CURRENT[item[0]])))
            comps.append(_component_stream(tag, cid, name, obs))
        streams.append(
            f'    <DeviceStream name="{dev["name"]}" uuid="{dev["uuid"]}">\n'
            + "".join(comps)
            + "    </DeviceStream>\n"
        )
    return _streams_document("".join(streams), 1, seq)


# /sample replays spindle-speed and execution history at 1 Hz, oldest
# first, interleaved so every observation has its own sequence number.
SPEED_HISTORY = [12110.0, 12200.5, 12305.8, 12400.2, 12450.0]
EXEC_HISTORY = ["READY", "ACTIVE", "ACTIVE", "ACTIVE", "ACTIVE"]


def sample_xml(count: int) -> str:
    dev = SIMPLE_DEVICES[0]
    by_id = {
        item[0]: (tag, cid, name, item) for tag, cid, name, items in _walk(dev) for item in items
    }
    n = max(1, min(int(count), len(SPEED_HISTORY)))
    per_comp = {}
    seq = 0
    for i in range(n):
        for item_id, value in (("spindle_speed", str(SPEED_HISTORY[i])), ("exec", EXEC_HISTORY[i])):
            tag, cid, name, item = by_id[item_id]
            seq += 1
            per_comp.setdefault((tag, cid, name), []).append(
                (item[2], _observation(item, seq, value, offset=n - i))
            )
    comps = "".join(_component_stream(t, c, nm, obs) for (t, c, nm), obs in per_comp.items())
    body = (
        f'    <DeviceStream name="{dev["name"]}" uuid="{dev["uuid"]}">\n'
        + comps
        + "    </DeviceStream>\n"
    )
    return _streams_document(body, 1, seq)


# --- Assets / Error documents ----------------------------------------------


def assets_xml() -> str:
    body = "  <Assets>\n"
    for asset_id, tool_id, serial, life, tool_number in ASSETS:
        body += (
            f'    <CuttingTool assetId="{asset_id}" toolId="{tool_id}" '
            f'serialNumber="{serial}" deviceUuid="{SIMPLE_DEVICES[0]["uuid"]}" '
            f'timestamp="{_ts(3600)}">\n'
            "      <CuttingToolLifeCycle>\n"
            "        <CutterStatus><Status>AVAILABLE</Status></CutterStatus>\n"
        )
        for life_type, value in life:
            body += (
                f'        <ToolLife type="{life_type}" countDirection="DOWN">{value}</ToolLife>\n'
            )
        body += (
            f"        <ProgramToolNumber>{tool_number}</ProgramToolNumber>\n"
            "      </CuttingToolLifeCycle>\n"
            "    </CuttingTool>\n"
        )
    body += "  </Assets>\n"
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<MTConnectAssets xmlns="urn:mtconnect.org:MTConnectAssets:{SCHEMA_VERSION}">\n'
        f'  <Header creationTime="{_ts()}" sender="{SENDER}" instanceId="{INSTANCE_ID}" '
        f'version="{AGENT_VERSION}" assetBufferSize="{ASSET_BUFFER_SIZE}" '
        f'assetCount="{len(ASSETS)}" deviceModelChangeTime="{MODEL_CHANGE_TIME}"/>\n'
        + body
        + "</MTConnectAssets>\n"
    )


def error_xml(code: str, text: str) -> bytes:
    """MTConnectError document (errorCode from ErrorCodeType)."""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<MTConnectError xmlns="urn:mtconnect.org:MTConnectError:{SCHEMA_VERSION}">\n'
        f'  <Header creationTime="{_ts()}" sender="{SENDER}" instanceId="{INSTANCE_ID}" '
        f'version="{AGENT_VERSION}" bufferSize="{BUFFER_SIZE}"/>\n'
        "  <Errors>\n"
        f'    <Error errorCode="{code}">{escape(text)}</Error>\n'
        "  </Errors>\n"
        "</MTConnectError>\n"
    ).encode()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = parse_qs(parsed.query)
        if path == "/probe":
            body = probe_xml().encode()
        elif path == "/current":
            body = current_xml().encode()
        elif path == "/sample":
            try:
                count = int((qs.get("count") or ["20"])[0])
            except ValueError:
                self._send(
                    400, error_xml("INVALID_REQUEST", "count must be an integer"), "application/xml"
                )
                return
            body = sample_xml(count).encode()
        elif path == "/assets":
            body = assets_xml().encode()
        elif FLAVOR == "rich":
            self._send(
                404,
                error_xml("NO_DEVICE", f"Could not find device for path {path}"),
                "application/xml",
            )
            return
        else:
            self._send(404, b"not found\n", "text/plain")
            return
        self._send(200, body, "application/xml")

    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print(f"[mtconnect-agent] {self.address_string()} {fmt % args}")


if __name__ == "__main__":
    print(f"[mtconnect-agent] listening on {HOST_PORT[0]}:{HOST_PORT[1]} (flavor: {FLAVOR})")
    ThreadingHTTPServer(HOST_PORT, Handler).serve_forever()
