"""OIDA DNP3 mock outstation built on yadnp3 (Apache-2.0 opendnp3 fork).

Behaviour is driven by environment variables (see ``Config.from_env``); one image serves
the basic, complex, TLS, multi-address, enhanced and file-transfer compose services.
"""

from __future__ import annotations

import logging
import math
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path

import opendnp3

log = logging.getLogger("dnp3-mock")

CERT_DIR = Path(os.environ.get("DNP3_CERT_DIR", "/app/certs"))

SAMPLE_FILES = {
    "config.txt": "# DNP3 Outstation Configuration\nslave_address={slave}\nmaster_address={master}\n",
    "firmware_info.txt": "Firmware: OIDA-DNP3-FT v1.0.0\nHardware: Rev-B\nSerial: OIDA-FT-001\n",
    "event_log.csv": "timestamp,group,index,value,quality\n2025-01-15T10:00:00,BI,0,1,ONLINE\n",
    "subdir/nested_file.txt": "nested file\n",
}


def _env_int(name: str, default: int, *aliases: str) -> int:
    for key in (name, *aliases):
        raw = os.environ.get(key)
        if raw is not None:
            try:
                return int(raw)
            except ValueError:
                log.warning("ignoring non-integer %s=%r", key, raw)
    return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def _env_bool(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


@dataclass
class Config:
    port: int
    outstation_addr: int
    master_addr: int
    bi: int
    ai: int
    ct: int
    bo: int
    ao: int
    frozen_ct: int
    octet: int
    update_interval: float
    cold_restart_secs: int
    warm_restart_ms: int
    device_name: str
    hardware_version: str
    software_version: str
    serial: str
    tls: bool
    tls_dns_name: str
    file_dir: Path

    @classmethod
    def from_env(cls) -> Config:
        ct = _env_int("DNP3_CT_COUNT", 5)
        return cls(
            port=_env_int("DNP3_PORT", 20000),
            outstation_addr=_env_int("DNP3_OUTSTATION_ADDR", 1024, "DNP3_SLAVE_ADDR"),
            master_addr=_env_int("DNP3_MASTER_ADDR", 1),
            bi=_env_int("DNP3_BI_COUNT", 10),
            ai=_env_int("DNP3_AI_COUNT", 10),
            ct=ct,
            bo=_env_int("DNP3_BO_COUNT", 5),
            ao=_env_int("DNP3_AO_COUNT", 5),
            frozen_ct=_env_int("DNP3_FROZEN_COUNTER_COUNT", ct),
            octet=_env_int("DNP3_OCTET_COUNT", 0),
            update_interval=_env_float("DNP3_UPDATE_INTERVAL", 5.0),
            cold_restart_secs=_env_int("DNP3_COLD_RESTART_DELAY", 60),
            warm_restart_ms=_env_int("DNP3_WARM_RESTART_DELAY", 5000),
            device_name=os.environ.get("DNP3_DEVICE_NAME", "OIDA DNP3 Mock"),
            hardware_version=os.environ.get("DNP3_HARDWARE_VERSION", "Rev-A"),
            software_version=os.environ.get("DNP3_SOFTWARE_VERSION", "1.0.0"),
            serial=os.environ.get("DNP3_SERIAL", "OIDA-DNP3-001"),
            tls=_env_bool("DNP3_TLS"),
            tls_dns_name=os.environ.get("DNP3_TLS_DNS_NAME", "localhost"),
            file_dir=Path(os.environ.get("DNP3_FILE_DIR", "/app/files")),
        )


class OidaCommandHandler(opendnp3.ICommandHandler):
    """Accepts CROB / analog output commands for in-range indices and echoes them into state."""

    def __init__(self, cfg: Config) -> None:
        super().__init__()
        self.cfg = cfg
        self._lock = threading.Lock()

    def Begin(self) -> None:
        pass

    def End(self) -> None:
        pass

    def _in_range(self, command: object, index: int) -> bool:
        limit = (
            self.cfg.bo if isinstance(command, opendnp3.ControlRelayOutputBlock) else self.cfg.ao
        )
        return 0 <= index < limit

    def Select(self, command: object, index: int) -> opendnp3.CommandStatus:
        if self._in_range(command, index):
            return opendnp3.CommandStatus.SUCCESS
        return opendnp3.CommandStatus.NOT_SUPPORTED

    def Operate(self, command, index, handler, op_type):  # noqa: ANN001
        if not self._in_range(command, index):
            return opendnp3.CommandStatus.NOT_SUPPORTED
        flags = opendnp3.Flags(0x01)  # ONLINE
        builder = opendnp3.UpdateBuilder()
        if isinstance(command, opendnp3.ControlRelayOutputBlock):
            code = command.opType
            on = code in (opendnp3.OperationType.LATCH_ON, opendnp3.OperationType.PULSE_ON)
            log.info("CROB index=%d code=%s -> BO=%s", index, code, on)
            builder.Update(opendnp3.BinaryOutputStatus(on), index)
        else:
            log.info("analog output index=%d value=%s", index, command.value)
            builder.Update(opendnp3.AnalogOutputStatus(float(command.value)), index)
        with self._lock:
            self.outstation.Apply(builder.Build())
        return opendnp3.CommandStatus.SUCCESS

    outstation: opendnp3.IOutstation  # set after AddOutstation


class OidaApplication(opendnp3.IOutstationApplication):
    def __init__(self, cfg: Config) -> None:
        super().__init__()
        self.cfg = cfg

    def SupportsWriteAbsoluteTime(self) -> bool:
        return False

    def WriteAbsoluteTime(self, timestamp: object) -> bool:
        return False

    def SupportsAssignClass(self) -> bool:
        return False

    def GetApplicationIIN(self) -> opendnp3.ApplicationIIN:
        return opendnp3.ApplicationIIN()

    def ColdRestartSupport(self) -> opendnp3.RestartMode:
        return opendnp3.RestartMode.SUPPORTED_DELAY_COARSE

    def WarmRestartSupport(self) -> opendnp3.RestartMode:
        return opendnp3.RestartMode.SUPPORTED_DELAY_FINE

    def ColdRestart(self) -> int:
        log.info("cold restart requested, delay=%ds", self.cfg.cold_restart_secs)
        return self.cfg.cold_restart_secs

    def WarmRestart(self) -> int:
        log.info("warm restart requested, delay=%dms", self.cfg.warm_restart_ms)
        return self.cfg.warm_restart_ms

    def Now(self) -> opendnp3.UTCTimestamp:
        import time

        return opendnp3.UTCTimestamp(int(time.time() * 1000))


class FsFileHandler(opendnp3.IFileHandler):
    """Serves DNP3_FILE_DIR over Group 70. Paths are confined to the root."""

    _EPOCH_MS = 0

    def __init__(self, root: Path) -> None:
        super().__init__()
        self.root = root.resolve()
        self._lock = threading.Lock()
        self._handles: dict[int, dict] = {}
        self._next = 1

    def _resolve(self, name: str) -> Path | None:
        target = (self.root / name.lstrip("/")).resolve()
        if target == self.root or self.root in target.parents:
            return target
        return None

    @staticmethod
    def _perms() -> opendnp3.FilePermissions:
        rw = opendnp3.FilePermissionSet(True, True, False)
        ro = opendnp3.FilePermissionSet(True, False, False)
        return opendnp3.FilePermissions(rw, ro, ro)

    def _fill_info(self, info: opendnp3.FileInfo, path: Path, name: str) -> None:
        info.fileName = name
        info.permissions = self._perms()
        info.timeOfCreation = int(path.stat().st_mtime * 1000)
        if path.is_dir():
            info.type = opendnp3.FileType.DIRECTORY
            info.size = len(list(path.iterdir()))
        else:
            info.type = opendnp3.FileType.SIMPLE_FILE
            info.size = path.stat().st_size

    def _dir_blob(self, path: Path) -> bytes:
        blob = b""
        for child in sorted(path.iterdir()):
            info = opendnp3.FileInfo()
            self._fill_info(info, child, child.name)
            name = child.name.encode()
            ts = info.timeOfCreation
            blob += struct.pack("<HHHI", 18, len(name), int(info.type), info.size)
            blob += bytes((ts >> (8 * i)) & 0xFF for i in range(6))
            blob += struct.pack("<H", info.permissions.ToRaw()) + name
        return blob

    def GetFileInfo(self, filename: str) -> opendnp3.FileCommandResult:
        result = opendnp3.FileCommandResult()
        path = self._resolve(filename)
        if path is None or not path.exists():
            result.status = opendnp3.FileStatus.NOT_EXIST
            return result
        result.status = opendnp3.FileStatus.SUCCESS
        self._fill_info(result.info, path, filename)
        return result

    def OpenFile(self, filename, authKey, permissions, mode, maxBlockSize, requestId):  # noqa: N803, ANN001
        result = opendnp3.FileOpenResult()
        path = self._resolve(filename)
        with self._lock:
            if mode == opendnp3.FileMode.READ:
                if path is None or not path.exists():
                    result.status = opendnp3.FileStatus.NOT_EXIST
                    return result
                data = self._dir_blob(path) if path.is_dir() else path.read_bytes()
                entry = {"mode": mode, "data": data, "bs": maxBlockSize}
                result.fileSize = len(data)
            elif mode == opendnp3.FileMode.WRITE:
                if path is None or path == self.root or path.is_dir():
                    result.status = opendnp3.FileStatus.PERMISSION_DENIED
                    return result
                entry = {"mode": mode, "path": path, "buf": b"", "bs": maxBlockSize}
                result.fileSize = 0
            else:
                result.status = opendnp3.FileStatus.INVALID_MODE
                return result
            handle = self._next
            self._next += 1
            self._handles[handle] = entry
        result.status = opendnp3.FileStatus.SUCCESS
        result.fileHandle = handle
        result.maxBlockSize = maxBlockSize
        return result

    def ReadBlock(self, fileHandle, blockNum):  # noqa: N803, ANN001
        result = opendnp3.FileBlockResult()
        with self._lock:
            entry = self._handles.get(fileHandle)
        if entry is None or entry["mode"] != opendnp3.FileMode.READ:
            result.status = opendnp3.FileStatus.NOT_OPENED
            return result
        bs = entry["bs"]
        offset = blockNum * bs
        result.status = opendnp3.FileStatus.SUCCESS
        result.data = list(entry["data"][offset : offset + bs])
        result.lastBlock = offset + bs >= len(entry["data"])
        return result

    def WriteBlock(self, fileHandle, blockNum, lastBlock, data):  # noqa: N803, ANN001
        with self._lock:
            entry = self._handles.get(fileHandle)
            if entry is None or entry["mode"] != opendnp3.FileMode.WRITE:
                return opendnp3.FileStatus.NOT_OPENED
            entry["buf"] += bytes(data)
        return opendnp3.FileStatus.SUCCESS

    def CloseFile(self, fileHandle, requestId):  # noqa: N803, ANN001
        with self._lock:
            entry = self._handles.pop(fileHandle, None)
        if entry is None:
            return opendnp3.FileStatus.NOT_OPENED
        if entry["mode"] == opendnp3.FileMode.WRITE:
            entry["path"].parent.mkdir(parents=True, exist_ok=True)
            entry["path"].write_bytes(entry["buf"])
        return opendnp3.FileStatus.SUCCESS

    def DeleteFile(self, filename: str):
        path = self._resolve(filename)
        if path is None or path == self.root or not path.exists():
            return opendnp3.FileStatus.NOT_EXIST
        if path.is_dir():
            return opendnp3.FileStatus.PERMISSION_DENIED
        path.unlink()
        return opendnp3.FileStatus.SUCCESS

    def AbortFile(self, fileHandle) -> None:  # noqa: N803, ANN001
        with self._lock:
            self._handles.pop(fileHandle, None)

    def AuthenticateFile(self, username: str, password: str):
        # Lab mock: no file credentials are configured, so every login is refused.
        result = opendnp3.OutstationFileAuthResult()
        result.status = opendnp3.FileStatus.PERMISSION_DENIED
        result.authKey = 0
        return result


def create_sample_files(cfg: Config) -> None:
    for rel, body in SAMPLE_FILES.items():
        path = cfg.file_dir / rel
        if path.exists():
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body.format(slave=cfg.outstation_addr, master=cfg.master_addr))


def ensure_tls_certs(dns_name: str) -> tuple[str, str, str]:
    """Return (peer_ca, cert, key). Reuses mounted certs, else generates a self-signed pair."""
    CERT_DIR.mkdir(parents=True, exist_ok=True)
    cert, key, ca = CERT_DIR / "server.pem", CERT_DIR / "server-key.pem", CERT_DIR / "ca.pem"
    client = CERT_DIR / "client.pem"
    if not (cert.exists() and key.exists()):
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "3650",
                "-subj", f"/CN={dns_name}",
                "-addext", f"subjectAltName=DNS:{dns_name},DNS:localhost,IP:127.0.0.1",
                "-keyout", str(key), "-out", str(cert),
            ],
            check=True,
            capture_output=True,
        )  # fmt: skip
    # Trust the CA when present so CA-issued client certs validate; else trust our own cert.
    if ca.exists():
        peer = ca
    else:
        peer = client if client.exists() else cert
        if peer is cert:
            client.write_bytes(cert.read_bytes())
    return str(peer), str(cert), str(key)


class DataModel:
    """Initial point values and the periodic update cycle."""

    OCTET_LABELS = ("firmware-hash", "config-rev", "vendor-blob")

    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg

    def _flags(self) -> opendnp3.Flags:
        return opendnp3.Flags(0x01)

    def initial(self) -> opendnp3.Updates:
        return self.cycle(0)

    def cycle(self, n: int) -> opendnp3.Updates:
        cfg, flags = self.cfg, self._flags()
        b = opendnp3.UpdateBuilder()
        for i in range(cfg.bi):
            b.Update(opendnp3.Binary(((n + i) % 4) < 2, flags), i)
        for i in range(cfg.ai):
            b.Update(opendnp3.Analog(100.0 + 10.0 * i + 5.0 * math.sin(0.1 * n + i), flags), i)
        for i in range(cfg.ct):
            b.Update(opendnp3.Counter(n * (i + 1), flags), i)
        if n == 0:
            for i in range(cfg.bo):
                b.Update(opendnp3.BinaryOutputStatus(False), i)
            for i in range(cfg.ao):
                b.Update(opendnp3.AnalogOutputStatus(0.0), i)
        return b.Build()


def main() -> int:
    if "--healthcheck" in sys.argv:
        port = _env_int("DNP3_PORT", 20000)
        try:
            socket.create_connection(("127.0.0.1", port), timeout=5).close()
        except OSError:
            return 1
        return 0

    level = {"DEBUG": logging.DEBUG, "WARN": logging.WARNING, "WARNING": logging.WARNING,
             "ERROR": logging.ERROR}.get(os.environ.get("DNP3_LOG_LEVEL", "INFO").upper(),
                                         logging.INFO)  # fmt: skip
    logging.basicConfig(level=level, format="%(asctime)s %(levelname)s %(message)s")

    cfg = Config.from_env()
    log.info("OIDA DNP3 outstation (yadnp3 %s)", getattr(opendnp3, "__version__", "?"))
    log.info(
        "bind=0.0.0.0:%d outstation_addr=%d master_addr=%d", cfg.port, cfg.outstation_addr,
        cfg.master_addr,
    )  # fmt: skip
    log.info(
        "points: %d BI, %d AI, %d CT, %d FCT, %d BO, %d AO, %d OS",
        cfg.bi, cfg.ai, cfg.ct, cfg.frozen_ct, cfg.bo, cfg.ao, cfg.octet,
    )  # fmt: skip
    log.info("device=%r serial=%r tls=%s", cfg.device_name, cfg.serial, cfg.tls)

    create_sample_files(cfg)

    manager = opendnp3.DNP3Manager(4)
    endpoint = opendnp3.IPEndpoint("0.0.0.0", cfg.port)
    accept = opendnp3.ServerAcceptMode.CloseExisting
    if cfg.tls:
        peer, cert, key = ensure_tls_certs(cfg.tls_dns_name)
        tls = opendnp3.TLSConfig(peer, cert, key, False, False, True, True)
        channel = manager.AddTLSServer(
            "oida-dnp3", opendnp3.levels.NOTHING, accept, endpoint, tls, None
        )
        log.info("TLS enabled (mutual certificate validation, peer trust=%s)", peer)
    else:
        channel = manager.AddTCPServer("oida-dnp3", opendnp3.levels.NOTHING, accept, endpoint, None)

    # yadnp3 builds every point type with the same count; see README for the consequence.
    size = max(cfg.bi, cfg.ai, cfg.ct, cfg.frozen_ct, cfg.bo, cfg.ao, cfg.octet, 1)
    stack = opendnp3.OutstationStackConfig(opendnp3.DatabaseConfig(size))
    stack.link.LocalAddr = cfg.outstation_addr
    stack.link.RemoteAddr = cfg.master_addr
    stack.outstation.params.allowUnsolicited = True
    stack.outstation.params.respondToAnyMaster = True

    commands = OidaCommandHandler(cfg)
    outstation = channel.AddOutstation(
        "oida-outstation", commands, OidaApplication(cfg), stack,
        fileHandler=FsFileHandler(cfg.file_dir),
    )  # fmt: skip
    commands.outstation = outstation

    model = DataModel(cfg)
    outstation.Apply(model.initial())
    outstation.Enable()
    log.info("server bound and accepting connections on port %d", cfg.port)

    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())

    interval = max(cfg.update_interval, 0.1)
    n = 0
    while not stop.wait(interval):
        n += 1
        outstation.Apply(model.cycle(n))
    log.info("shutting down")
    outstation.Disable()
    manager.Shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
