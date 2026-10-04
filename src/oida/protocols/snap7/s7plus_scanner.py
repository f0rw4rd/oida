#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
S7CommPlus Scanner (Layer 1)

Wraps the s7commplus library client for session-level operations against
S7-1200/1500 PLCs: DB list/read/write, CPU state control, protection level.
Detection and identification live in s7plus_probe (stdlib-only); this module
is only imported when the S7+ engine actually needs a session and therefore
requires the ``s7`` extra (python-snap7 for classic, s7commplus for S7+).
"""

from typing import Any, Dict, Optional

from oida.protocols.snap7.s7plus_probe import S7PlusIdentification
from oida.utils import NetworkScanner
from oida.utils.lazy_import import lazy_import
from oida.utils.ics_logger import get_module_logger

logger = get_module_logger(__name__)

_s7commplus = lazy_import(
    "s7commplus",
    "S7CommPlus",
    install_hint="pip install oida-ics[s7]",
)


class S7PlusScanner(NetworkScanner):
    """Siemens S7CommPlus (S7-1200/1500) session scanner.

    Internal building block wrapped by the ``s7`` Layer-2 connection class;
    never register this as the dispatched protocol class.
    """

    def __init__(self, args: Dict[str, Any]):
        super().__init__(args)
        self.password = args.get("password", "")
        self.rack = args.get("rack", 0)
        self.slot = args.get("slot", 1)
        self.client = None
        # Identification captured by the Layer-2 probe before the session.
        self.identification: Optional[S7PlusIdentification] = None

    def get_protocol_name(self) -> str:
        return "S7CommPlus"

    def get_default_port(self) -> int:
        return 102

    def check_dependencies(self) -> bool:
        return _s7commplus.is_available

    def connect(
        self,
        host: str,
        port: int,
        identification: Optional[S7PlusIdentification] = None,
    ) -> Any:
        """Open an S7CommPlus session.

        ``identification`` is the probe result from the Layer-2 fork; when it
        says the PLC advertises only a SessionKey family, the session attempt
        is expected to be refused by locked firmware and the caller reports
        the identification anyway.
        """
        client_mod = _s7commplus()
        client = client_mod.S7CommPlusClient()
        password = self.password if self.password else None
        client.connect(host=host, port=port, rack=self.rack, slot=self.slot, password=password)
        self.client = client
        return client

    def disconnect(self) -> None:
        if self.client is not None:
            try:
                self.client.disconnect()
            except Exception as exc:  # noqa: BLE001 - teardown must not mask results
                logger.debug("S7+ disconnect error: %s", exc)
            self.client = None

    def identify(self) -> Dict[str, Any]:
        """Identification dict from the probe (no session needed)."""
        if self.identification is None:
            return {}
        return self.identification.to_dict()

    def get_protection_level(self) -> Optional[int]:
        if self.client is None:
            return None
        return self.client.protection_level

    def get_cpu_state(self) -> str:
        if self.client is None:
            return "UNKNOWN"
        return self.client.get_cpu_state()

    def list_datablocks(self) -> list:
        if self.client is None:
            return []
        return self.client.list_datablocks()

    def db_read(self, db_number: int, start: int, size: int) -> bytes:
        if self.client is None:
            return b""
        return self.client.db_read(db_number, start, size)

    def db_write(self, db_number: int, start: int, data: bytes) -> None:
        if self.client is None:
            return
        self.client.db_write(db_number, start, data)

    def set_plc_operating_state(self, state: int) -> None:
        """state: 1 = STOP, 2 = RUN, 3 = HOT_RESTART (library convention)."""
        if self.client is None:
            return
        self.client.set_plc_operating_state(state)

    def get_plc_datetime(self) -> Optional[str]:
        if self.client is None:
            return None
        return getattr(self.client, "get_plc_datetime", lambda: None)()

    def discover(self) -> Dict[str, Any]:
        """Session-level discovery: CPU state + protection level."""
        result: Dict[str, Any] = {}
        if self.client is None:
            return result
        try:
            result["cpu_state"] = self.get_cpu_state()
        except Exception as exc:  # noqa: BLE001 - tolerate per-field failures
            logger.debug("S7+ cpu state failed: %s", exc)
        try:
            level = self.get_protection_level()
            if level is not None:
                result["protection_level"] = level
        except Exception as exc:  # noqa: BLE001
            logger.debug("S7+ protection level failed: %s", exc)
        return result
