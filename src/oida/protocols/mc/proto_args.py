"""
Argument parser definition for the Mitsubishi MC/MELSEC protocol

This module registers MC-specific command-line arguments using the
central proto_args_factory functions for standard option groups.
"""

from oida.utils.proto_args_factory import (
    create_protocol_parser,
    add_target_argument,
    add_network_options,
    add_dangerous_options,
)


def proto_args(parser, parents):
    """Register MC-specific arguments"""
    mc_parser = create_protocol_parser(
        parser,
        name="mc",
        help_text="Mitsubishi MC/MELSEC scanner (PLC read-only, remote ops gated)",
        description="Scan Mitsubishi Q/L/iQ-R/iQ-L PLCs over the MC protocol "
        "(3E binary frame) for CPU type/code identity, batch device reads, and "
        "confirm-gated remote operations. MC carries no authentication - the "
        "finding this scanner reports.",
        parents=parents,
        epilog="""
Examples:
  # CPU identity + default device reads
  oida mc 10.0.0.2

  # Batch reads
  oida mc 10.0.0.2 --read-words D100:10
  oida mc 10.0.0.2 --read-bits M0:16

  # Remote operations (STATE-CHANGE, require --confirm)
  oida mc 10.0.0.2 --remote-run --confirm
  oida mc 10.0.0.2 --remote-stop --confirm
  oida mc 10.0.0.2 --remote-pause --confirm
  oida mc 10.0.0.2 --remote-reset --confirm
  oida mc 10.0.0.2 --remote-latchclear --confirm
  oida mc 10.0.0.2 --remote-lock --mc-password 1234 --confirm
  oida mc 10.0.0.2 --remote-unlock --mc-password 1234 --confirm
""",
    )

    add_target_argument(mc_parser)

    network = add_network_options(
        mc_parser,
        default_port=5007,
        default_timeout=5,
        port_help="MC protocol port. MC has no fixed port: it is configured per "
        "Ethernet module, so pass the module's MC port (default: 5007, the "
        "MELSOFT/GX Works TCP port)",
        timeout_help="Socket timeout in seconds (default: 5)",
    )
    network.add_argument(
        "--plc-type",
        choices=["Q", "L", "QnA", "iQ-R", "iQ-L"],
        default="Q",
        help="PLC series, selects the 3E frame dialect (default: Q)",
    )

    # ========================================================================
    # Discovery Options (read-only)
    # ========================================================================
    discovery_group = mc_parser.add_argument_group("Discovery Options")

    discovery_group.add_argument(
        "--read-words",
        metavar="DEV:COUNT",
        help="Batch-read COUNT 16-bit word devices starting at DEV "
        "(e.g. D100:10; COUNT defaults to 10, capped at 256)",
    )

    discovery_group.add_argument(
        "--read-bits",
        metavar="DEV:COUNT",
        help="Batch-read COUNT bit devices starting at DEV "
        "(e.g. M0:16; COUNT defaults to 16, capped at 256)",
    )

    # ========================================================================
    # Remote Operations (STATE-CHANGE on a real PLC - all require --confirm)
    # ========================================================================
    remote_group = mc_parser.add_argument_group(
        "Remote Operations (state-change: require --confirm)"
    )

    remote_group.add_argument(
        "--remote-run",
        action="store_true",
        help="Remote RUN the PLC (optionally clear devices via --clear-mode)",
    )
    remote_group.add_argument(
        "--clear-mode",
        type=int,
        default=0,
        metavar="N",
        help="Device-clear mode for --remote-run: 0 none, 1 clear non-latched "
        "non-file, 2 clear all (default: 0)",
    )
    remote_group.add_argument(
        "--force-exec",
        action="store_true",
        help="Force remote ops to execute even from an unconditional-wait state",
    )
    remote_group.add_argument(
        "--remote-stop",
        action="store_true",
        help="Remote STOP the PLC",
    )
    remote_group.add_argument(
        "--remote-pause",
        action="store_true",
        help="Remote PAUSE the PLC (Q, L, QnA, iQ-R and iQ-L CPUs)",
    )
    remote_group.add_argument(
        "--remote-reset",
        action="store_true",
        help="Remote RESET the PLC CPU",
    )
    remote_group.add_argument(
        "--remote-latchclear",
        action="store_true",
        help="Clear the latch area (PLC must be stopped)",
    )
    remote_group.add_argument(
        "--remote-lock",
        action="store_true",
        help="Lock the PLC against remote operations",
    )
    remote_group.add_argument(
        "--remote-unlock",
        action="store_true",
        help="Unlock remote operations (password for locked PLCs)",
    )
    remote_group.add_argument(
        "--mc-password",
        default="",
        metavar="PW",
        help="Password for --remote-lock/--remote-unlock (4 characters on most series)",
    )

    # --confirm comes from the factory; every remote op above requires it.
    add_dangerous_options(mc_parser, include_fuzz=False)

    return mc_parser
