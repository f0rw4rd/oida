"""Pre-release review regressions for the BACnet runner."""

import asyncio
from unittest.mock import AsyncMock, Mock, patch

from oida.protocols.bacnet import bacnet
from tests.unit.bacnet.conftest import create_mock_args, create_mock_logger
from tests.unit.bacnet.test_objects_async import (
    _obj_types,
    _string_response,
    _uint_response,
)


@patch("oida.protocols.bacnet.mixins.objects._load_bacpypes3")
def test_unknown_optional_program_property_does_not_fail_scan(mock_load):
    # reasonForHalt and friends are optional: a device without them answers
    # Error(unknown-property), raised by bacpypes3 as ErrorRejectAbortNack.
    # That is "property absent", not a failed --enum-programs run.
    types = _obj_types()
    mock_load.return_value = types
    nack = types["ErrorRejectAbortNack"]

    s = object.__new__(bacnet)
    s.args = create_mock_args()
    s.logger = create_mock_logger()
    s.results = {"data": {}}
    s.host = "192.168.1.100"
    s.devices = {1001: {"device_id": 1001, "address": "192.168.1.100"}}
    s.objects = {1001: {"program": [1]}}

    app = AsyncMock()
    app.request = AsyncMock(
        side_effect=[
            _string_response("P"),
            _uint_response(0),
            _uint_response(0),
            nack(),  # reasonForHalt: Error(unknown-property)
            None,
            None,
            None,
            None,
        ]
    )
    asyncio.run(s._bacpypes3_enum_programs(app, Mock(), 1001, 5.0))

    assert s.results.get("success") is not False, s.results
    assert "error" not in s.results, s.results
