"""Round-2 regression: ASTM must not default to the HL7/MLLP crash monitor."""

import pytest

from oida.fuzz.protocols.astm import ASTMFuzzer

pytestmark = pytest.mark.core


def test_default_monitor_is_not_hl7():
    # HL7Monitor needs an MSA reply an ASTM peer never sends -> false crash.
    assert "hl7" not in ASTMFuzzer.DEFAULT_MONITORS
    assert ASTMFuzzer.DEFAULT_MONITORS.startswith("socket:")
