#!/usr/bin/env python3
"""
Mock MTConnect Agent for OIDA testing

Serves the four REST documents a real agent (cppagent-style) offers:
- /probe   device information model (devices, components, data items)
- /current latest value of every data item
- /sample  observation history (?count=N)
- /assets  cutting tools and other assets

Pure stdlib, no auth (which is the finding the scanner reports: the
MTConnect spec has no authentication at all).

MTCONNECT_FLAVOR selects the device model (default "simple"):
  simple   one mill, flat DIRECT <DataItems> containers - the shape the
           scanner walked when it was written (kept as the baseline).
  rich     TWO devices; the first nests <Components> recursively (an
           Axes with Rotary sub-axes), puts data items on a Composition,
           and carries a <Reference> - the shapes real cppagent models
           actually use, and the shapes a naive walk silently drops.
           The 404 body is a proper MTConnect ErrorStreams document
           instead of plain text.
"""

import os
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

AGENT_VERSION = "1.7.0.1"
INSTANCE_ID = 1730000000
SENDER = "mock-agent"
HOST_PORT = ("0.0.0.0", int(os.environ.get("MTCONNECT_PORT", "5000")))
FLAVOR = os.environ.get("MTCONNECT_FLAVOR", "simple")

# Device model: one 3-axis mill, components with DIRECT <DataItems>
# containers only (the scanner walks exactly this shape).
DEVICE = {
    "name": "Big Mill 3-axis",
    "uuid": "000-001",
    "serial": "BM-2019-0042",
    "manufacturer": "BigTool",
}

# (component, dataitems) - component elements carry a <DataItems> child.
COMPONENTS = [
    (
        "Controller",
        [
            ("avail", "AVAILABILITY", "EVENT", ""),
            ("exec", "EXECUTION", "EVENT", ""),
            ("mode", "CONTROLLER_MODE", "EVENT", ""),
            ("prog", "PROGRAM", "EVENT", ""),
            ("line", "LINE", "EVENT", ""),
            ("message", "MESSAGE", "EVENT", ""),
        ],
    ),
    (
        "Axes",
        [
            ("spindle_speed", "SPINDLE_SPEED", "SAMPLE", "REVOLUTION/MINUTE"),
            ("xpos", "POSITION", "SAMPLE", "MILLIMETER"),
            ("ypos", "POSITION", "SAMPLE", "MILLIMETER"),
            ("zpos", "POSITION", "SAMPLE", "MILLIMETER"),
        ],
    ),
    (
        "Systems",
        [
            ("power", "POWER_STATE", "EVENT", ""),
            ("log", "LOGIC_PROGRAM", "EVENT", ""),
        ],
    ),
]

# Current values for the EVENT/SAMPLE data items above.
CURRENT = {
    "avail": "AVAILABLE",
    "exec": "ACTIVE",
    "mode": "AUTOMATIC",
    "prog": "part-0421.nc",
    "line": "341",
    "message": "",
    "spindle_speed": "12450.0",
    "xpos": "142.31",
    "ypos": "-18.7",
    "zpos": "83.05",
    "power": "ON",
    "log": "",
}

ASSETS = [
    (
        "CuttingTool",
        "F00-ABC-123",
        "1.412.0",
        [
            ("ToolLife", "MINUTE", "37.5"),
            ("ToolLife", "PART_COUNT", "142"),
            ("ProgramToolNumber", "", "3"),
        ],
    ),
    (
        "CuttingTool",
        "T12-DEF-456",
        "1.412.0",
        [
            ("ToolLife", "MINUTE", "112.0"),
            ("ProgramToolNumber", "", "12"),
        ],
    ),
]

# --- rich flavor model -----------------------------------------------------

# Second device: a lathe whose structure stresses the walker - nested
# Components (Axes > Rotary), data items on a Composition, a DataItem
# Reference, and units the flat model never exercises.
RICH_DEVICE = {
    "name": "Turn Lathe 2-axis",
    "uuid": "000-002",
    "serial": "TL-2021-0007",
    "manufacturer": "BigTool",
}

# Current values keyed by data-item id across both devices.
RICH_CURRENT = {
    "t_avail": "AVAILABLE",
    "t_exec": "READY",
    "t_mode": "MANUAL",
    "t_spindle": "2200.0",
    "t_xpos": "88.4",
    "t_zpos": "-12.6",
    "t_cwall": "0.5",
    "t_clight": "ON",
    "t_chuck": "OPEN",
    "t_part": "flange-0088",
}


def _rich_probe_xml() -> str:
    """Two-device model: nested Components + Composition + Reference."""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<MTConnectDevices xmlns="urn:mtconnect.org:MTConnectDevices:2.0">\n'
        '  <Header assetCount="2" assetBufferSize="1024" bufferSize="400" '
        f'instanceId="{INSTANCE_ID}" sender="{SENDER}" version="{AGENT_VERSION}"/>\n'
        "  <Devices>\n"
        # --- device 1: the mill, but with a nested Axes/Linear structure --
        '    <Device id="mill1" name="Big Mill 3-axis" uuid="000-001" '
        'serialNumber="BM-2019-0042" manufacturer="BigTool">\n'
        "      <Components>\n"
        '        <Axes id="axes" name="axes">\n'
        "          <Components>\n"
        '            <Linear id="x" name="X">\n'
        "              <DataItems>\n"
        '                <DataItem id="xpos" type="POSITION" category="SAMPLE" '
        'units="MILLIMETER" compositionId="xcomp"/>\n'
        "              </DataItems>\n"
        "            </Linear>\n"
        '            <Linear id="y" name="Y">\n'
        "              <DataItems>\n"
        '                <DataItem id="ypos" type="POSITION" category="SAMPLE" '
        'units="MILLIMETER"/>\n'
        "              </DataItems>\n"
        "            </Linear>\n"
        "          </Components>\n"
        "          <DataItems>\n"
        '            <DataItem id="spindle_speed" type="SPINDLE_SPEED" '
        'category="SAMPLE" units="REVOLUTION/MINUTE"/>\n'
        "          </DataItems>\n"
        "        </Axes>\n"
        '        <Controller id="controller" name="controller">\n'
        "          <DataItems>\n"
        '            <DataItem id="exec" type="EXECUTION" category="EVENT"/>\n'
        '            <DataItem id="prog" type="PROGRAM" category="EVENT"/>\n'
        "          </DataItems>\n"
        "        </Controller>\n"
        "      </Components>\n"
        "      <Compositions>\n"
        '        <Composition id="xcomp" type="AXIS"/>\n'
        "      </Compositions>\n"
        "    </Device>\n"
        # --- device 2: the lathe -----------------------------------------
        '    <Device id="lathe1" name="Turn Lathe 2-axis" uuid="000-002" '
        'serialNumber="TL-2021-0007" manufacturer="BigTool">\n'
        "      <Components>\n"
        '        <Axes id="laxes" name="axes">\n'
        "          <Components>\n"
        '            <Rotary id="spindle" name="C">\n'
        "              <DataItems>\n"
        '                <DataItem id="t_spindle" type="SPINDLE_SPEED" '
        'category="SAMPLE" units="REVOLUTION/MINUTE"/>\n'
        "              </DataItems>\n"
        "            </Rotary>\n"
        '            <Linear id="lz" name="Z">\n'
        "              <DataItems>\n"
        '                <DataItem id="t_zpos" type="POSITION" category="SAMPLE" '
        'units="MILLIMETER"/>\n'
        "              </DataItems>\n"
        "            </Linear>\n"
        "          </Components>\n"
        "        </Axes>\n"
        '        <Controller id="lc" name="controller">\n'
        "          <DataItems>\n"
        '            <DataItem id="t_exec" type="EXECUTION" category="EVENT"/>\n'
        '            <DataItem id="t_avail" type="AVAILABILITY" category="EVENT"/>\n'
        "          </DataItems>\n"
        "        </Controller>\n"
        '        <Systems id="lsys" name="systems">\n'
        "          <Components>\n"
        '            <Electric id="lelec" name="electric">\n'
        "              <DataItems>\n"
        '                <DataItem id="t_cwall" type="WALL_CLOCK" '
        'category="EVENT" units="SECOND"/>\n'
        "              </DataItems>\n"
        "            </Electric>\n"
        '            <Hydraulic id="lhyd" name="hydraulic">\n'
        "              <DataItems>\n"
        '                <DataItem id="t_chuck" type="CHUCK_STATE" '
        'category="EVENT"/>\n'
        "              </DataItems>\n"
        "            </Hydraulic>\n"
        "          </Components>\n"
        "        </Systems>\n"
        "      </Components>\n"
        "    </Device>\n"
        "  </Devices>\n"
        "</MTConnectDevices>\n"
    )


def _rich_current_xml() -> str:
    def ev(item, typ, val):
        return (
            f'          <{typ} dataItemId="{item}" name="{item}" '
            f'timestamp="{_ts()}">{val}</{typ}>\n'
        )

    def sm(item, typ, val, seq, units=""):
        u = f' units="{units}"' if units else ""
        return (
            f'          <{typ} dataItemId="{item}" name="{item}"{u} '
            f'timestamp="{_ts()}" sequence="{seq}">{val}</{typ}>\n'
        )

    mill = (
        '      <ComponentStream component="Axes" name="axes">\n'
        "        <Samples>\n"
        + sm("spindle_speed", "SPINDLE_SPEED", "12450.0", 100, "REVOLUTION/MINUTE")
        + sm("xpos", "POSITION", "142.31", 101, "MILLIMETER")
        + sm("ypos", "POSITION", "-18.7", 102, "MILLIMETER")
        + "        </Samples>\n"
        "      </ComponentStream>\n"
        '      <ComponentStream component="Controller" name="controller">\n'
        "        <Events>\n"
        + ev("exec", "EXECUTION", "ACTIVE")
        + ev("prog", "PROGRAM", "part-0421.nc")
        + "        </Events>\n"
        "      </ComponentStream>\n"
    )
    lathe = (
        '      <ComponentStream component="Axes" name="axes">\n'
        "        <Samples>\n"
        + sm("t_spindle", "SPINDLE_SPEED", "2200.0", 200, "REVOLUTION/MINUTE")
        + sm("t_zpos", "POSITION", "-12.6", 201, "MILLIMETER")
        + "        </Samples>\n"
        "      </ComponentStream>\n"
        '      <ComponentStream component="Controller" name="controller">\n'
        "        <Events>\n"
        + ev("t_avail", "AVAILABILITY", "AVAILABLE")
        + ev("t_exec", "EXECUTION", "READY")
        + "        </Events>\n"
        "      </ComponentStream>\n"
        '      <ComponentStream component="Systems" name="systems">\n'
        "        <Events>\n"
        + ev("t_cwall", "WALL_CLOCK", "0.5")
        + ev("t_chuck", "CHUCK_STATE", "OPEN")
        + "        </Events>\n"
        "      </ComponentStream>\n"
    )
    body = (
        '    <DeviceStream name="Big Mill 3-axis" uuid="000-001">\n'
        + mill
        + "    </DeviceStream>\n"
        '    <DeviceStream name="Turn Lathe 2-axis" uuid="000-002">\n'
        + lathe
        + "    </DeviceStream>\n"
    )
    return _streams_document(body, 202, 100, 202)


def _error_streams_xml(code: str, text: str) -> bytes:
    """A proper MTConnect ErrorStreams 404 body (rich flavor only)."""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<MTConnectError xmlns="urn:mtconnect.org:MTConnectError:2.0">\n'
        '  <Header sender="' + SENDER + f'" instanceId="{INSTANCE_ID}" '
        f'version="{AGENT_VERSION}"/>\n'
        "  <Errors>\n"
        f'    <Error errorCode="{code}" >{text}</Error>\n'
        "  </Errors>\n"
        "</MTConnectError>\n"
    ).encode()


# /sample replay window (most recent last).
SAMPLE_WINDOW = 20


def _ts(offset: float = 0.0) -> str:
    return datetime.fromtimestamp(time.time() - offset, tz=timezone.utc).isoformat()


def probe_xml() -> str:
    comps = []
    seq = 1
    for comp_name, items in COMPONENTS:
        dis = []
        for item_id, dtype, cat, units in items:
            extra = f' units="{units}"' if units else ""
            dis.append(f'      <DataItem id="{item_id}" type="{dtype}" category="{cat}"{extra}/>')
        comps.append(
            "    <Components>\n"
            f'      <{comp_name} id="{comp_name.lower()}">\n'
            "        <DataItems>\n" + "\n".join(dis) + "\n"
            "        </DataItems>\n"
            f"      </{comp_name}>\n"
            "    </Components>\n"
        )
        seq += 1
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<MTConnectDevices xmlns="urn:mtconnect.org:MTConnectDevices:2.0" '
        'xmlns:m="urn:mtconnect.org:MTConnectDevices:2.0">\n'
        '  <Header assetCount="2" assetBufferSize="1024" '
        f'bufferSize="{SAMPLE_WINDOW * 20}" componentBufferSize="32" '
        f'instanceId="{INSTANCE_ID}" sender="{SENDER}" '
        f'version="{AGENT_VERSION}" deviceModelChangeTime="{_ts(7200)}"/>\n'
        "  <Devices>\n"
        f'    <Device id="dev1" name="{DEVICE["name"]}" uuid="{DEVICE["uuid"]}" '
        f'serialNumber="{DEVICE["serial"]}" manufacturer="{DEVICE["manufacturer"]}">\n'
        + "".join(comps)
        + "      <DataItems>\n"
        '        <DataItem id="d0" type="ASSET_CHANGED" category="EVENT"/>\n'
        "      </DataItems>\n"
        "    </Device>\n"
        "  </Devices>\n"
        "</MTConnectDevices>\n"
    )


def _header(next_seq: int, first: int, last: int) -> str:
    return (
        '  <Header nextSequence="{}" firstSequence="{}" lastSequence="{}" '
        'assetCount="{}" assetBufferSize="1024" bufferSize="{}" '
        'instanceId="{}" sender="{}" version="{}"/>\n'.format(
            next_seq,
            first,
            last,
            len(ASSETS),
            SAMPLE_WINDOW * 20,
            INSTANCE_ID,
            SENDER,
            AGENT_VERSION,
        )
    )


def _streams_document(body: str, next_seq: int, first: int, last: int) -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<MTConnectStreams xmlns="urn:mtconnect.org:MTConnectStreams:2.0">\n'
        + _header(next_seq, first, last)
        + "  <Streams>\n"
        + body
        + "  </Streams>\n"
        "</MTConnectStreams>\n"
    )


def _simple_streams_document(body: str, next_seq: int, first: int, last: int) -> str:
    """Simple flavor: one device, the classic wrapped shape."""
    return _streams_document(
        '    <DeviceStream name="{}" uuid="{}">\n'.format(DEVICE["name"], DEVICE["uuid"])
        + body
        + "    </DeviceStream>\n",
        next_seq,
        first,
        last,
    )


def current_xml() -> str:
    comp_bodies = []
    for comp_name, items in COMPONENTS:
        elems = []
        for item_id, dtype, cat, units in items:
            value = CURRENT.get(item_id, "")
            if cat == "EVENT":
                el = "        <Events>\n"
                el += f'          <{dtype} dataItemId="{item_id}" name="{item_id}" timestamp="{_ts()}">{value}</{dtype}>\n'
                el += "        </Events>\n"
            else:
                el = "        <Samples>\n"
                el += f'          <{dtype} dataItemId="{item_id}" name="{item_id}" timestamp="{_ts()}" sequence="1">{value}</{dtype}>\n'
                el += "        </Samples>\n"
            elems.append(el)
        comp_bodies.append(
            f'      <ComponentStream component="{comp_name}" name="{comp_name.lower()}">\n'
            + "".join(elems)
            + "      </ComponentStream>\n"
        )
    return _simple_streams_document("".join(comp_bodies), 21, 1, 20)


def sample_xml(count: int) -> str:
    # Replay the spindle-speed and execution history at 1 Hz, oldest first.
    speed_hist = [12110.0, 12200.5, 12305.8, 12400.2, 12450.0]
    exec_hist = ["READY", "ACTIVE", "ACTIVE", "ACTIVE", "ACTIVE"]
    n = max(1, min(int(count), len(speed_hist)))
    body = '      <ComponentStream component="Axes" name="axes">\n        <Samples>\n'
    for i in range(n):
        seq = i + 1
        body += (
            f'          <SPINDLE_SPEED dataItemId="spindle_speed" name="spindle_speed" '
            f'timestamp="{_ts(n - i)}" sequence="{seq}">{speed_hist[i]}</SPINDLE_SPEED>\n'
        )
    body += "        </Samples>\n      </ComponentStream>\n"
    body += '      <ComponentStream component="Controller" name="controller">\n        <Events>\n'
    for i in range(n):
        seq = i + 1
        body += (
            f'          <EXECUTION dataItemId="exec" name="exec" '
            f'timestamp="{_ts(n - i)}" sequence="{seq}">{exec_hist[i]}</EXECUTION>\n'
        )
    body += "        </Events>\n      </ComponentStream>\n"
    return _simple_streams_document(body, n + 1, 1, n)


def assets_xml() -> str:
    body = "  <Assets>\n"
    for atype, aid, avers, life in ASSETS:
        body += f'    <{atype} assetId="{aid}" timestamp="{_ts(3600)}">\n'
        body += f"      <CuttingToolDefinition>{aid}.xml</CuttingToolDefinition>\n"
        for tag, units, val in life:
            body += (
                f'      <CuttingToolLife type="{tag}" units="{units}" '
                f'countDirection="DOWN">{val}</CuttingToolLife>\n'
            )
        body += f"    </{atype}>\n"
    body += "  </Assets>\n"
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<MTConnectAssets xmlns="urn:mtconnect.org:MTConnectAssets:2.0">\n'
        + _header(0, 0, 0)
        + body
        + "</MTConnectAssets>\n"
    )


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = parse_qs(parsed.query)
        rich = FLAVOR == "rich"
        if path == "/probe":
            body = _rich_probe_xml().encode() if rich else probe_xml().encode()
        elif path == "/current":
            body = _rich_current_xml().encode() if rich else current_xml().encode()
        elif path == "/sample":
            try:
                count = int((qs.get("count") or ["20"])[0])
            except ValueError:
                self._send(400, b"bad count\n", "text/plain")
                return
            body = sample_xml(count).encode()
        elif path == "/assets":
            body = assets_xml().encode()
        else:
            if rich:
                self._send(
                    404,
                    _error_streams_xml("NO_DEVICE", f"Could not find device for path {path}"),
                    "application/xml",
                )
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
