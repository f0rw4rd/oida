"""HART-IP listener command table against hartip-py's command numbering."""

import pytest

from oida.pcap.hartip import HART_COMMANDS, WRITE_COMMANDS

hartip_constants = pytest.importorskip("hartip.constants")


@pytest.mark.parametrize(
    "number, enum_name, listener_name",
    [
        (71, "LOCK_DEVICE", "Lock Device"),
        (76, "READ_LOCK_DEVICE_STATE", "Read Lock Device State"),
        (77, "SEND_COMMAND_TO_SUB_DEVICE", "Send Command to Sub-Device"),
        (78, "READ_AGGREGATED_COMMANDS", "Read Aggregated Commands"),
        (79, "WRITE_DEVICE_VARIABLE", "Write Device Variable"),
    ],
)
def test_lock_and_sub_device_commands_named_like_hartip(number, enum_name, listener_name):
    assert hartip_constants.HARTCommand[enum_name] == number
    assert HART_COMMANDS[number] == listener_name


def test_lock_device_counts_as_a_state_change():
    """A Cmd 71 lock/unlock on the wire changes device state, like the other writes."""
    assert 71 in WRITE_COMMANDS
    assert 76 not in WRITE_COMMANDS
