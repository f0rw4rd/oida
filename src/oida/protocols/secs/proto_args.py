"""
Argument parser definition for the SECS/GEM (HSMS) protocol

This module registers SECS-specific command-line arguments using the
central proto_args_factory functions for standard option groups.
"""

from oida.utils.proto_args_factory import (
    create_protocol_parser,
    add_target_argument,
    add_network_options,
    add_dangerous_options,
)


def proto_args(parser, parents):
    """Register SECS/GEM-specific arguments"""
    secs_parser = create_protocol_parser(
        parser,
        name="secs",
        help_text="SECS/GEM (HSMS) scanner (equipment survey, remote command gated)",
        description="Scan semiconductor equipment over SECS-II/HSMS-SS (TCP) "
        "for communication state and identity (S1F1), status variables "
        "(S1F11/S1F3), equipment constants (S2F29/S2F13), alarms (S5F5), "
        "and process programs (S7F19). SECS-II carries no authentication - "
        "the finding this scanner reports.",
        parents=parents,
        epilog="""
Examples:
  # Communication state + identity + default survey
  oida secs 10.0.0.2

  # Status-variable and equipment-constant values
  oida secs 10.0.0.2 --read-svs 7001,7002
  oida secs 10.0.0.2 --read-ecs 8001

  # Remote command (STATE-CHANGE, requires --confirm)
  oida secs 10.0.0.2 --remote-command START --confirm
""",
    )

    add_target_argument(secs_parser)

    network = add_network_options(
        secs_parser,
        default_port=5000,
        default_timeout=10,
        port_help="HSMS-SS port (default: 5000, SEMI E37 default)",
        timeout_help="HSMS timer bound in seconds (default: 10)",
    )
    network.add_argument(
        "--device-id",
        type=int,
        default=0,
        metavar="ID",
        help="HSMS session/device id (default: 0)",
    )

    # ========================================================================
    # Discovery Options (read-only)
    # ========================================================================
    discovery_group = secs_parser.add_argument_group("Discovery Options")

    discovery_group.add_argument(
        "--read-svs",
        metavar="SV[,SV...]",
        help="Read status-variable values by SVID via S1F3 (e.g. 7001,7002)",
    )
    discovery_group.add_argument(
        "--read-ecs",
        metavar="EC[,EC...]",
        help="Read equipment-constant values by ECID via S2F13 (e.g. 8001)",
    )
    discovery_group.add_argument(
        "--skip-survey",
        action="store_true",
        help="Skip the S1F11/S2F29/S5F5/S7F19 survey; identity only",
    )

    # ========================================================================
    # Remote Command (STATE-CHANGE on real equipment - requires --confirm)
    # ========================================================================
    remote_group = secs_parser.add_argument_group(
        "Remote Command (state-change: requires --confirm)"
    )

    remote_group.add_argument(
        "--remote-command",
        metavar="RCMD",
        help="Send an S2F41 remote command (e.g. START, STOP) - state change",
    )
    remote_group.add_argument(
        "--rcmd-param",
        action="append",
        metavar="NAME=VALUE",
        help="Parameter for --remote-command (repeatable)",
    )

    # --confirm comes from the factory; the remote command requires it.
    add_dangerous_options(secs_parser, include_fuzz=False)

    return secs_parser
