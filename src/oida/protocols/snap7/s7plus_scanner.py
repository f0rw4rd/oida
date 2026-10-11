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
    "Client",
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
        # True when the plaintext session was refused and TLS was negotiated.
        self.tls_negotiated = False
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
        client = _s7commplus.Client()  # s7commplus.Client
        password = self.password if self.password else None
        try:
            client.connect(host=host, port=port, rack=self.rack, slot=self.slot, password=password)
        except Exception as exc:  # noqa: BLE001 - classified below
            # TLS-only PLCs fail the plaintext session with the library's own
            # guidance message (connection.py: "V2 requires TLS. Use
            # use_tls=True."). Follow it: one retry with TLS enabled, no client
            # certificate (anonymous engineering-client handshake).
            if "use_tls=True" not in str(exc):
                raise
            client = _s7commplus.Client()
            client.connect(
                host=host,
                port=port,
                rack=self.rack,
                slot=self.slot,
                use_tls=True,
                password=password,
            )
            self.tls_negotiated = True
        self.client = client
        return client

    def disconnect(self, connection: Any = None) -> None:
        """Close the S7+ session. ``connection`` is accepted (and ignored) to
        match the base-class disconnect(connection) signature the Layer-2
        cleanup() calls; the client reference is what holds the socket."""
        if self.client is not None:
            try:
                self.client.disconnect()
            except Exception as exc:  # noqa: BLE001 - teardown must not mask results
                logger.debug("S7+ disconnect error: %s", exc)
            self.client = None
            self.tls_negotiated = False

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

    def db_read_multi(self, items: list) -> list:
        """Batched DB read: items are (db_number, start_offset, size) tuples."""
        if self.client is None:
            return []
        return self.client.db_read_multi(items)

    def db_write_multi(self, items: list) -> None:
        """Batched DB write: items are (db_number, start, data, DataType) tuples."""
        if self.client is None:
            return
        self.client.db_write_multi(items)

    def set_plc_operating_state(self, state: int) -> None:
        """state: 1 = STOP, 2 = RUN, 3 = HOT_RESTART (library convention)."""
        if self.client is None:
            return
        self.client.set_plc_operating_state(state)

    # ------------------------------------------------------------------
    # Memory areas (I/Q/M/timers/counters)
    # ------------------------------------------------------------------

    # Area letter -> native object RID (s7commplus protocol.py Ids).
    AREA_RIDS = {"I": 80, "Q": 81, "M": 82, "C": 83, "T": 84}

    def read_area(self, area: str, start: int, size: int) -> bytes:
        """Read a controller memory area ('I'|'Q'|'M'|'C'|'T')."""
        if self.client is None:
            return b""
        return self.client.read_area(self.AREA_RIDS[area.upper()], start, size)

    def write_area(self, area: str, start: int, data: bytes) -> None:
        if self.client is None:
            return
        self.client.write_area(self.AREA_RIDS[area.upper()], start, data)

    # ------------------------------------------------------------------
    # Symbol browsing / tag access (optimized DBs need LID paths, not offsets)
    # ------------------------------------------------------------------

    def browse(self) -> list:
        """Full per-tag symbol tree: name, access_sequence, datatype, offsets."""
        if self.client is None:
            return []
        return self.client.browse()

    def read_tags(self, names: list) -> list:
        """Read symbolic tags by name; one TagResult per name."""
        if self.client is None:
            return []
        return self.client.read_tags(names)

    def write_tag(self, name: str, data: bytes) -> None:
        if self.client is None:
            return
        self.client.write_tag(name, data)

    def write_tags(self, values: dict) -> list:
        """Write several named tags in one request; one TagResult per item."""
        if self.client is None:
            return []
        return self.client.write_tags(values)

    def read_tag(self, name: str) -> bytes:
        """Read one symbolic tag by name (raises on a PLC-reported error)."""
        if self.client is None:
            return b""
        return self.client.read_tag(name)

    def resolve_tag(self, name: str) -> Any:
        """Resolve a browsed tag name to its typed symbolic descriptor."""
        if self.client is None:
            return None
        return self.client.resolve_tag(name)

    def refresh_tag_catalog(self) -> Any:
        """Browse the PLC and replace the cached symbolic tag catalog."""
        if self.client is None:
            return None
        return self.client.refresh_tag_catalog()

    def invalidate_tag_catalog(self) -> None:
        """Discard cached browse metadata after a PLC layout change."""
        if self.client is None:
            return
        self.client.invalidate_tag_catalog()

    # ------------------------------------------------------------------
    # Explore (object tree / compressed XML metadata on FW 4.5+)
    # ------------------------------------------------------------------

    def explore_xml(self, explore_id: int = 0) -> Optional[str]:
        """EXPLORE an object and return its decompressed XML metadata, or None."""
        if self.client is None:
            return None
        return self.client.explore_xml(explore_id)

    def explore_tree(self, explore_id: int = 0, attributes: Optional[list] = None) -> bytes:
        """EXPLORE an object and return the raw (undecompressed) response payload."""
        if self.client is None:
            return b""
        return self.client.explore(explore_id, attributes)

    # ------------------------------------------------------------------
    # Blocks
    # ------------------------------------------------------------------

    # Block letter -> s7commplus Ids constants.
    BLOCK_TYPE_RIDS = {"DB": 25, "FB": 23, "FC": 24, "SDB": 26, "SFB": 32, "SFC": 33}

    def upload_block(self, block_type: str, block_number: int) -> bytes:
        """Upload (read) a program block; block_type 'DB'|'FB'|'FC'|..."""
        if self.client is None:
            return b""
        return self.client.upload_block(self.BLOCK_TYPE_RIDS[block_type.upper()], block_number)

    def download_block(self, block_type: str, block_number: int, data: bytes) -> None:
        if self.client is None:
            return
        self.client.download_block(self.BLOCK_TYPE_RIDS[block_type.upper()], block_number, data)

    # ------------------------------------------------------------------
    # Alarms / subscriptions
    # ------------------------------------------------------------------

    def read_alarms(self) -> list:
        """Snapshot of the PLC's active alarms (no subscription needed)."""
        if self.client is None:
            return []
        return self.client.read_alarms()

    def create_subscription(self, items, cycle_ms: int = 100) -> int:
        """Create a data subscription; returns the subscription object id."""
        if self.client is None:
            return 0
        return self.client.create_subscription(items, cycle_ms=cycle_ms)

    def receive_subscription_notification(self, subscription_id: Optional[int] = None):
        if self.client is None:
            return None
        return self.client.receive_subscription_notification(subscription_id)

    def delete_subscription(self, subscription_id: int) -> None:
        if self.client is None:
            return
        self.client.delete_subscription(subscription_id)

    def iter_subscription_notifications(self, subscription_id: int, limit: Optional[int] = None):
        """Yield routed notifications for one subscription, optionally bounded."""
        if self.client is None:
            return iter(())
        return self.client.iter_subscription_notifications(subscription_id, limit)

    def subscription_diagnostics(self, subscription_id: int) -> Any:
        """Queue overflow / sequence-gap counters for one active subscription."""
        if self.client is None:
            return None
        return self.client.subscription_diagnostics(subscription_id)

    def resubscribe(self) -> Any:
        """Recreate data subscriptions lost with the previous session."""
        if self.client is None:
            return None
        return self.client.resubscribe()

    def forget_lost_subscriptions(self) -> None:
        """Stop remembering subscriptions lost with the previous session."""
        if self.client is None:
            return
        self.client.forget_lost_subscriptions()

    def add_subscription_callback(self, subscription_id: int, callback) -> None:
        if self.client is None:
            return
        self.client.add_subscription_callback(subscription_id, callback)

    def remove_subscription_callback(self, subscription_id: int, callback) -> None:
        if self.client is None:
            return
        self.client.remove_subscription_callback(subscription_id, callback)

    # ------------------------------------------------------------------
    # Alarm subscriptions (separate object stream from data-change subs)
    # ------------------------------------------------------------------

    def create_alarm_subscription(
        self,
        language_ids: Optional[list] = None,
        domains: Optional[list] = None,
        credit_limit: int = 10,
    ) -> int:
        if self.client is None:
            return 0
        return self.client.create_alarm_subscription(
            language_ids=language_ids, domains=domains, credit_limit=credit_limit
        )

    def receive_alarm_notification(self, language_ids: Optional[list] = None) -> Any:
        if self.client is None:
            return None
        return self.client.receive_alarm_notification(language_ids=language_ids)

    def delete_alarm_subscription(self, subscription_id: int) -> None:
        if self.client is None:
            return
        self.client.delete_alarm_subscription(subscription_id)

    # ------------------------------------------------------------------
    # Session state
    # ------------------------------------------------------------------

    def session_state(self) -> Dict[str, Any]:
        """Negotiated session facts for the result envelope."""
        if self.client is None:
            return {}
        return {
            "connected": self.client.connected,
            "protocol_version": self.client.protocol_version,
            "session_setup_ok": self.client.session_setup_ok,
            "tls_active": self.client.tls_active,
        }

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
