"""A BACnet device error reply must not abort the scan.

bacpypes3 raises Error/Reject/Abort (ErrorRejectAbortNack) from ``app.request``
as BaseException, which ``except Exception`` does not catch. CI-safe: no
network, ``app.request`` is stubbed.
"""

import asyncio
from unittest.mock import AsyncMock, Mock


from oida.protocols.bacnet import bacnet
from oida.protocols.bacnet.constants import _load_bacpypes3
from tests.unit.bacnet.conftest import create_mock_args, create_mock_logger


def _scanner(**args):
    inst = object.__new__(bacnet)
    inst.args = create_mock_args(**args)
    inst.logger = create_mock_logger()
    inst.results = {"data": {}}
    inst.host = "192.0.2.1"
    inst.devices = {}
    inst.objects = {}
    return inst


def _nack():
    # What a device error reply really raises: an ErrorPDU (an
    # ErrorRejectAbortNack, hence a BaseException) carrying an errorCode.
    err = _load_bacpypes3()["ErrorPDU"]()
    err.errorCode = "unknownObject"
    return err


def _app():
    app = Mock()
    app.request = AsyncMock(side_effect=_nack())
    return app


def test_errorrejectabortnack_is_baseexception():
    cls = _load_bacpypes3()["ErrorRejectAbortNack"]
    print(cls.__mro__)
    assert BaseException in cls.__mro__
    assert not issubclass(cls, Exception)


def test_read_single_property_error_reply_fails_scan_without_crash():
    s = _scanner(read="analogInput:999:presentValue")
    asyncio.run(s._bacpypes3_read_single_property(_app(), Mock(), 1.0))
    assert s.results["success"] is False
    assert s.results["error"]
    s.logger.fail.assert_called()


def test_read_properties_error_reply_skipped_without_crash():
    s = _scanner()
    out = asyncio.run(s._bacpypes3_read_properties(_app(), Mock(), 1234, 1.0))
    assert out == {}


def test_discover_device_error_reply_does_not_crash():
    s = _scanner()
    s._bacpypes3_who_is_instance = AsyncMock(return_value=None)
    assert asyncio.run(s._bacpypes3_discover_device(_app(), Mock(), 2.0)) is None


def test_successful_single_read_untouched():
    s = _scanner(read="analogInput:1:presentValue")
    app = Mock()
    app.request = AsyncMock(return_value=None)
    asyncio.run(s._bacpypes3_read_single_property(app, Mock(), 1.0))
    assert "success" not in s.results
