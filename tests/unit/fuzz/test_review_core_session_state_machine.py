"""Regression tests for state_machine review findings."""

import pytest

from oida.fuzz.core.session.state_machine import (
    ProtocolState,
    StateMachine,
    StateTransitionError,
    TransitionRule,
)


def _chain():
    a = ProtocolState("A")
    b = ProtocolState("B", requires=["A"])
    c = ProtocolState("C", requires=["B"])
    return StateMachine(initial_state=a, states=[a, b, c])


def test_require_state_walks_multi_hop_chain():
    sm = _chain()
    sm.require_state("C")
    assert sm.current_state.name == "C"


def test_require_state_unreachable_still_raises():
    a = ProtocolState("A")
    b = ProtocolState("B", requires=["Z"])
    z = ProtocolState("Z", requires=["B"])
    sm = StateMachine(initial_state=a, states=[a, b, z])
    with pytest.raises(StateTransitionError):
        sm.require_state("B")
    assert sm.current_state.name == "A"


def test_traverse_uses_direct_edge_from_side_branch():
    """Rules A->B, B->C, B->D, D->C: from D the legal route to C is D->C."""
    states = [ProtocolState(n) for n in "ABCD"]
    sm = StateMachine(
        initial_state=states[0],
        states=states,
        transitions=[
            TransitionRule("A", "B"),
            TransitionRule("B", "C"),
            TransitionRule("B", "D"),
            TransitionRule("D", "C"),
        ],
    )
    sm.set_state_no_setup("D")
    assert sm.traverse_to_state("C") is True
    assert sm.current_state.name == "C"


def test_traverse_does_not_reenter_initial_state():
    setups = []
    a = ProtocolState("A", setup=lambda: setups.append("A") or True)
    b = ProtocolState("B", requires=["A"])
    c = ProtocolState("C", requires=["A", "B"])
    sm = StateMachine(initial_state=a, states=[a, b, c])
    sm.set_state_no_setup("B")
    setups.clear()
    assert sm.traverse_to_state("C") is True
    assert setups == []
