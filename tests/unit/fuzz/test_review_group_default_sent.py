"""A boofuzz Group that is the sole fuzzable child must still send values[0].

Group.__init__ drops values[0] from the mutation list (it is only the default
render). When the Group is the request's only fuzzable child, the default is
never transmitted during fuzzing unless the first value is repeated. These
requests route the Group through a local ``_send_all`` helper; the invariant
checked here is protocol-agnostic: the default render appears among the
rendered mutations.
"""

import pytest
from boofuzz import Request
from boofuzz.mutation_context import MutationContext

from oida.fuzz.core.config import FuzzerConfig, ProtocolType
from oida.fuzz.core.connections import MockConnectionFactory
from oida.fuzz.protocols.ads import ADSFuzzer
from oida.fuzz.protocols.coap import CoAPFuzzer
from oida.fuzz.protocols.ethercat import EtherCATFuzzer
from oida.fuzz.protocols.goose import GOOSEFuzzer
from oida.fuzz.protocols.hart_ip import HARTIPFuzzer
from oida.fuzz.protocols.modbus import pdu
from oida.fuzz.protocols.modbus.tcp import ModbusFuzzer
from oida.fuzz.protocols.profinet import ProfinetDCPFuzzer
from oida.fuzz.protocols.s7comm import S7CommFuzzer

pytestmark = pytest.mark.core

_CFG = {
    S7CommFuzzer: ("127.0.0.1", 102, ProtocolType.TCP),
    CoAPFuzzer: ("127.0.0.1", 0, ProtocolType.UDP),
    HARTIPFuzzer: ("127.0.0.1", 5094, ProtocolType.UDP),
    ProfinetDCPFuzzer: ("127.0.0.1", 0, ProtocolType.RAW),
    EtherCATFuzzer: ("127.0.0.1", 0, ProtocolType.RAW),
    GOOSEFuzzer: ("00:00:00:00:00:00", 0, ProtocolType.RAW),
    ADSFuzzer: ("127.0.0.1", 48899, ProtocolType.UDP),
}

CASES = [
    (S7CommFuzzer, "S7Comm_ItemCount_Lie"),
    (S7CommFuzzer, "S7Comm_COTP_LastDataUnit"),
    (S7CommFuzzer, "S7Comm_TPKT_Length_Lie"),
    (CoAPFuzzer, "CoAP_OSCORE_Option_Malformed"),
    (CoAPFuzzer, "CoAP_High_Crash_Malformed"),
    (HARTIPFuzzer, "HARTIP_Short_Header"),
    (ProfinetDCPFuzzer, "ProfinetDCP_DataLength_Overflow"),
    (ProfinetDCPFuzzer, "ProfinetDCP_BlockLength_Lie"),
    (EtherCATFuzzer, "EtherCAT_Header_Length_Lie"),
    (EtherCATFuzzer, "EtherCAT_Cmd_Boundary"),
    (GOOSEFuzzer, "GOOSE_Header_Length_Lie"),
    (GOOSEFuzzer, "GOOSE_NumDatSetEntries_Lie"),
    (GOOSEFuzzer, "GOOSE_AllData_TypeConfusion"),
    (GOOSEFuzzer, "GOOSE_BER_TagLen_Underflow"),
    (ADSFuzzer, "ADS_Discovery_Malformed"),
    (ADSFuzzer, "ADS_Discovery_Count_Lie"),
    (ModbusFuzzer, "Quick_FC_Coverage"),
]


def _node(fuzzer_class, name):
    if fuzzer_class is ModbusFuzzer:
        f = ModbusFuzzer.__new__(ModbusFuzzer)
        f.unit_id = 1
        return Request(name, children=(f._create_mbap_header(), pdu.create_quick_fc_pdu()))
    ip, port, ptype = _CFG[fuzzer_class]
    config = FuzzerConfig(target_ip=ip, target_port=port, protocol_type=ptype, enumerate=False)
    config.log_session = False
    config.console_output = False
    config.skip_pre_send_checks = True
    config.web_interface = False
    config.enabled_requests = [name]
    fuzzer = fuzzer_class(config=config, connection_factory=MockConnectionFactory())
    for node in fuzzer.session.nodes.values():
        if node.name == name:
            return node
    raise AssertionError(f"node {name!r} not connected")


@pytest.mark.parametrize("fuzzer_class,request_name", CASES, ids=[c[1] for c in CASES])
def test_default_value_is_among_mutations(fuzzer_class, request_name):
    node = _node(fuzzer_class, request_name)
    default = node.render()
    muts = set()
    for i, m in enumerate(node.mutations(None)):
        if i > 500:
            break
        muts.add(node.render(MutationContext(m)))
    assert default in muts, request_name
