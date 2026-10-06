#!/usr/bin/env python3
"""Mock SECS/GEM equipment: real secsgem GemEquipmentHandler, PASSIVE.

The mock IS the secsgem library's equipment-side state machine: HSMS
select/linktest handling, SECS-II encode/decode, and the GEM model are
all real, so the genuine host client round-trips every byte through both
codecs. Seeded with custom SV/EC/alarm values so test assertions check
OUR data, not secsgem's built-ins.

  SVID 7001 "ChamberTemp" = 734 degC   (S1F11/S1F3)
  ECID 8001 "MaxTemp"     = 412        (HOLD 0..500, default 300; S2F29/S2F13)
  ALID 9001 "QuenchPump" / "quench pump failure"  (S5F5)

S7F19 (process programs) is deliberately NOT implemented - it is an
OPTIONAL GEM capability that many real tools omit, and the scanner
must report that honestly rather than hex-under-a-label.

S2F41 remote commands START/STOP are registered (RemoteControlCapability
ships the registry + dispatch) and recorded in a ledger the integration
tests verify via docker exec.

Two secsgem 0.3 defects are worked around here because a docker mock
must serve MANY sequential host sessions on one port:

1. The passive TcpServerConnection acceptor is ONE-SHOT: after its
   single accept it calls shutdown() on the LISTENING socket - which
   raises ENOTCONN on Linux, so close() never runs. The listener fd
   leaks while still bound: later host connects complete the TCP
   handshake into a queue nobody drains, and the host sees an HSMS
   select timeout. Fixed by monkey-patching the acceptor thread to a
   LOOPING acceptor that keeps the listener open (rejecting connects
   while a session is active) and closes it only on disable().

2. A GemEquipmentHandler does not survive repeated enable()/disable()
   cycles in one interpreter (select-state-machine transitions wedge:
   "Invalid source state for transition 'select'"). The supervisor
   therefore builds a FRESH handler per host session and re-binds.
"""

import os
import time

SVID = 7001
SV_VALUE = 734
ECID = 8001
EC_VALUE = 412
ALID = 9001
ALARM_NAME = "QuenchPump"
ALARM_TEXT = "quench pump failure"
ALARM_CODE = 0b10000000

RCMD_LEDGER = "/tmp/secs_rcmd.txt"
SESSION_PORT = int(os.environ.get("SECS_PORT", "5000"))


def _patch_looping_acceptor() -> None:
    """Replace secsgem's one-shot passive acceptor with a looping one.

    Same protocol as the original (tcp_server_connection.__server_thread):
    select/accept, set up the session socket, fire on_connected - but keep
    listening afterwards, and tear the listener down cleanly on disable().
    Name-mangled method patch: enable() dispatches through
    ``self.__server_thread`` == ``_TcpServerConnection__server_thread``.
    """
    import select as _select
    import socket as _socket

    import secsgem.common.tcp_server_connection as tsc

    def _looping_server_thread(self):
        def _log(msg):
            print(f"acceptor[{id(self) % 1000:03}]: {msg}", flush=True)

        self._server_sock = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
        self._server_sock.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
        # The session supervisor rebuilds handlers back-to-back; the previous
        # acceptor's listener may take a moment to release. Retry instead of
        # dying (a dead acceptor = dead mock).
        deadline = time.monotonic() + 10.0
        while True:
            try:
                self._server_sock.bind((self._settings.address, self._settings.port))
                break
            except OSError as e:
                _log(f"bind retry: {e}")
                if time.monotonic() > deadline:
                    _log("bind deadline exceeded, acceptor dying")
                    raise
                time.sleep(0.1)
        _log("listening")
        self._server_sock.listen(1)

        while not self._stop_server_thread:
            try:
                ready = _select.select([self._server_sock], [], [], self.select_timeout)
            except OSError:
                _log("select failed (listener closed?) - acceptor exiting")
                break  # listener closed under us (disable)
            if not ready[0]:
                continue
            try:
                conn, _addr = self._server_sock.accept()
            except OSError as e:
                _log(f"accept failed: {e} - acceptor exiting")
                break
            self._sock = conn
            self._socket.setsockopt(_socket.SOL_SOCKET, _socket.SO_KEEPALIVE, 1)
            self._socket.setblocking(0)
            self._connected = True
            self._start_receiver()
            try:
                self.on_connected({"source": self})
            except Exception:  # pylint: disable=broad-except
                pass
            # ONE SESSION per handler, by design: the supervisor builds a
            # fresh handler per host session (GEM state machines never
            # reset), so this acceptor closes the listener at accept time.
            # That both frees the port immediately for the next handler's
            # bind and makes it impossible for this stale handler to steal
            # the NEXT session - a stolen session select-wedges on the
            # still-COMMUNICATING GEM communication state machine.
            break

        try:
            self._server_sock.close()
            _log("listener closed, acceptor done")
        except OSError:
            pass
        self._stop_server_thread = False

    tsc.TcpServerConnection._TcpServerConnection__server_thread = _looping_server_thread

    # Connection._disconnected auto-restarts the acceptor when still enabled
    # (reconnect support). With the looping acceptor the thread is still
    # alive at that point, so the restart would produce TWO acceptors on one
    # connection object fighting over _server_sock (observed as alternating
    # EADDRINUSE / EBADF). The session supervisor owns the rebuild instead.
    def _no_restart(self, _):
        pass

    tsc.TcpServerConnection._disconnected = _no_restart


def _build_handler():
    import secsgem.secs.variables as sv
    from secsgem.gem import Alarm, EquipmentConstant, GemEquipmentHandler, StatusVariable
    from secsgem.hsms import DeviceType, HsmsConnectMode, HsmsSettings

    settings = HsmsSettings(
        address="0.0.0.0",
        port=SESSION_PORT,
        connect_mode=HsmsConnectMode.PASSIVE,
        device_type=DeviceType.EQUIPMENT,
        session_id=0,
    )

    class LedgerEquipment(GemEquipmentHandler):
        """Equipment whose remote commands land in the ledger."""

        def _ledger(self, line: str) -> None:
            with open(RCMD_LEDGER, "a") as f:
                f.write(line + "\n")

        def _on_rcmd_START(self):  # noqa: N802
            self._ledger("START")

        def _on_rcmd_STOP(self):  # noqa: N802
            self._ledger("STOP")

        def _on_rcmd_PROCESS(self, LOT=""):  # noqa: N802
            self._ledger(f"PROCESS LOT={LOT}")

    handler = LedgerEquipment(settings)

    # A param-accepting command (GEM S2F41 CPNAME/CPVAL): exercises the
    # scanner's --rcmd-param surface, which START/STOP (params=[]) reject.
    # ce_finished CEID is unregistered on purpose - secsgem skips unenabled
    # collection events, so no extra registration is needed.
    from secsgem.gem import RemoteCommand

    handler.remote_commands["PROCESS"] = RemoteCommand("PROCESS", "Process lot", ["LOT"], 21001)

    # Seeded by us so an assertion cannot pass on secsgem built-ins alone.
    handler.status_variables[SVID] = StatusVariable(
        SVID, "ChamberTemp", "degC", sv.U4, use_callback=False
    )
    handler.status_variables[SVID].value = SV_VALUE
    EC_MIN, EC_MAX, EC_DEFAULT = 0, 500, 300
    handler.equipment_constants[ECID] = EquipmentConstant(
        ECID, "MaxTemp", EC_MIN, EC_MAX, EC_DEFAULT, "degC", sv.U4, use_callback=False
    )
    handler.equipment_constants[ECID].value = EC_VALUE
    handler.alarms[ALID] = Alarm(ALID, ALARM_NAME, ALARM_TEXT, ALARM_CODE, 100, 101)
    return handler


def _session_done(handler) -> bool:
    """True once the handler's session has come and gone.

    Polls the acceptor's accept count and the connection's ``connected``
    flag instead of subscribing to protocol events: on a host that sends
    Separate before closing, ``protocol._on_disconnected`` raises
    (``disconnect`` from NOT_CONNECTED) inside the EventProducer dispatch
    and the "disconnected" event never fires - the receiver thread does
    reset ``_connected = False`` unconditionally, though (tcp_connection
    receiver_thread tail), so the flag is the reliable liveness source.
    """
    conn = getattr(handler.protocol, "_connection", None)
    if conn is None:
        return False
    accepted = getattr(conn, "_sock", None) is not None
    return accepted and not conn.connected


def main() -> None:
    _patch_looping_acceptor()
    print(f"secs-mock: HSMS PASSIVE supervisor on {SESSION_PORT}", flush=True)
    session_count = 0
    handler = _build_handler()
    handler.enable()
    session_count += 1
    print(f"secs-mock: session #{session_count} armed", flush=True)
    while True:
        # Serve until the host drops the session (see module docstring,
        # defect 2). Poll, since no event fires reliably (see
        # _session_done). Short interval: docker-proxy masks a
        # container-side listener gap as a silent 10 s hang for the host,
        # so the dead window must stay near zero.
        while not _session_done(handler):
            time.sleep(0.05)

        # One-session acceptors close the listener at accept time, so the
        # port is free the moment the session started; the fresh handler
        # binds immediately. Stale handler threads die with their sockets.
        handler = _build_handler()
        handler.enable()
        session_count += 1
        print(f"secs-mock: session #{session_count} armed", flush=True)


if __name__ == "__main__":
    main()
