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
"""

import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

AGENT_VERSION = "1.7.0.1"
INSTANCE_ID = 1730000000
SENDER = "mock-agent"
HOST_PORT = ("0.0.0.0", 5000)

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
        + '  <Streams>\n    <DeviceStream name="{}" uuid="{}">\n'.format(
            DEVICE["name"], DEVICE["uuid"]
        )
        + body
        + "    </DeviceStream>\n"
        "  </Streams>\n"
        "</MTConnectStreams>\n"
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
    return _streams_document("".join(comp_bodies), 21, 1, 20)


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
    return _streams_document(body, n + 1, 1, n)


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
        if path == "/probe":
            body = probe_xml().encode()
        elif path == "/current":
            body = current_xml().encode()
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
    print(f"[mtconnect-agent] listening on {HOST_PORT[0]}:{HOST_PORT[1]}")
    ThreadingHTTPServer(HOST_PORT, Handler).serve_forever()
