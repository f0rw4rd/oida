"""Every async BACnet entry point survives a device error reply.

bacpypes3 raises Error/Reject/Abort (ErrorRejectAbortNack, a BaseException) from
``app.request``; ``except Exception`` misses it and the whole scan crashes. This
sweeps all ``(self, app, ...)`` coroutines of the scanner with ``app.request``
stubbed to raise a real ErrorPDU and asserts nothing escapes. CI-safe: no
network, no docker.
"""

import asyncio
import inspect
from unittest.mock import AsyncMock, Mock

import pytest

from oida.protocols.bacnet import bacnet
from oida.protocols.bacnet.constants import _load_bacpypes3
from tests.unit.bacnet.conftest import create_mock_args, create_mock_logger

# Dump is a dispatcher; the argv-driven ``--call`` handlers (``_call_*``,
# ``_list_element``, ``_time_sync``, ``_send``) need real argv and are covered
# explicitly in the call.py tests below.
_SKIP = {"_async_handle_dump", "_send", "_list_element", "_time_sync"}

_KWARGS = {
    "device_id": 1234,
    "timeout": 1.0,
    "file_instance": 1,
    "obj_type": "analogInput",
    "instance": 1,
    "prop": "presentValue",
    "network_num": 5,
    "object_name": "x",
    "argv": [],
    "remove": False,
    "utc": False,
}


def _nack():
    err = _load_bacpypes3()["ErrorPDU"]()
    err.errorCode = "unknownObject"
    return err


def _scanner():
    inst = object.__new__(bacnet)
    inst.args = create_mock_args(
        read="analogInput:1:presentValue",
        write="analogOutput:1:presentValue=1",
        brute_force=True,
        test_dcc=True,
        test_reinit_pass=True,
    )
    inst.logger = create_mock_logger()
    inst.results = {"data": {}}
    inst.host = "192.0.2.1"
    # Pre-populate so object-driven loops actually issue requests.
    inst.devices = {1234: {"instance": 1234}}
    inst.objects = {
        1234: {
            t: [1, 2]
            for t in (
                "schedule",
                "calendar",
                "notification-class",
                "event-enrollment",
                "trend-log",
                "analogOutput",
                "analogInput",
                "analogValue",
                "binaryOutput",
                "binaryValue",
                "multiStateOutput",
                "loop",
                "program",
                "file",
                "life-safety-point",
                "life-safety-zone",
            )
        }
    }
    return inst


def _methods():
    out = []
    for name, fn in inspect.getmembers(bacnet, inspect.iscoroutinefunction):
        params = list(inspect.signature(fn).parameters)[1:]
        if name in _SKIP or name.startswith("_call_") or not params or params[0] != "app":
            continue
        out.append(name)
    return out


def _invoke(name):
    inst = _scanner()
    app = Mock()
    app.request = AsyncMock(side_effect=_nack())
    kwargs = {"app": app, "target_addr": Mock()}
    for p in list(inspect.signature(getattr(bacnet, name)).parameters)[1:]:
        if p in _KWARGS:
            kwargs[p] = _KWARGS[p]
    asyncio.run(getattr(inst, name)(**kwargs))
    return app


@pytest.mark.parametrize("name", _methods())
def test_error_reply_never_escapes(name):
    escaped = None
    try:
        _invoke(name)
    except BaseException as e:  # noqa: BLE001 - the point of the test
        escaped = e
    assert escaped is None, f"{name}: {type(escaped).__name__} escaped: {escaped!r}"


def test_sweep_actually_exercises_requests():
    """Guard against the sweep silently passing because nothing issues a request."""
    reached = [n for n in _methods() if _invoke(n).request.await_count > 0]
    assert len(reached) >= 40, reached


def test_guarded_request_converts_nack_only():
    from oida.protocols.bacnet.constants import BACnetDeviceError, guarded_request

    app = Mock()
    app.request = AsyncMock(side_effect=_nack())
    with pytest.raises(BACnetDeviceError) as ei:
        asyncio.run(guarded_request(app, Mock(), 1.0))
    assert ei.value.pdu is not None and isinstance(ei.value, Exception)
    with pytest.raises(BACnetDeviceError):
        asyncio.run(guarded_request(app, Mock()))


def test_guarded_request_passes_success_and_other_errors_through():
    from oida.protocols.bacnet.constants import guarded_request

    app = Mock()
    app.request = AsyncMock(return_value="ok")
    assert asyncio.run(guarded_request(app, Mock(), 1.0)) == "ok"
    assert asyncio.run(guarded_request(app, Mock())) == "ok"
    app.request = AsyncMock(side_effect=KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt):
        asyncio.run(guarded_request(app, Mock(), 1.0))
    app.request = AsyncMock(side_effect=asyncio.TimeoutError())
    with pytest.raises(asyncio.TimeoutError):
        asyncio.run(guarded_request(app, Mock(), 1.0))


# ---- call.py: --call handlers (argv-driven) ---------------------------------


def _failing_app():
    app = Mock()
    app.request = AsyncMock(side_effect=_nack())
    return app


def test_call_send_reports_error_reply_as_failure():
    ok, detail = asyncio.run(_scanner()._send(_failing_app(), Mock(), Mock(), 1.0))
    assert ok is False
    assert detail


def test_call_time_sync_error_reply_is_logged_failure():
    s = _scanner()
    asyncio.run(s._time_sync(_failing_app(), Mock(), 1.0, ["2024-01-01T00:00:00"], utc=False))
    s.logger.fail.assert_called()


def test_call_write_group_error_reply_is_logged_failure():
    s = _scanner()
    asyncio.run(s._call_write_group(_failing_app(), Mock(), 1234, 1.0, ["1:2:3.0"]))
    s.logger.fail.assert_called()


def test_call_read_property_error_reply_does_not_escape():
    s = _scanner()
    asyncio.run(
        s._call_read_property(_failing_app(), Mock(), 1234, 1.0, ["analogInput:1:presentValue"])
    )
    # The error reply is reported as an unreadable property, never as a value.
    s.logger.fail.assert_called_once_with("  analogInput:1:presentValue = <unreadable>")
    assert not s.logger.success.called
