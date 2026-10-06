"""
Argument parser definition for the Omron FINS protocol

This module registers FINS-specific command-line arguments using the
central proto_args_factory functions for standard option groups.
"""

from oida.utils.proto_args_factory import (
    create_protocol_parser,
    add_target_argument,
    add_network_options,
    add_dangerous_options,
)


def proto_args(parser, parents):
    """Register FINS-specific arguments"""
    fins_parser = create_protocol_parser(
        parser,
        name="fins",
        help_text="Omron FINS scanner (PLC read-only, UDP/TCP)",
        description="Scan Omron PLCs over FINS for CPU model, run status, and "
        "memory-area reads. FINS carries no authentication - the finding this "
        "scanner reports. All operations are read-only.",
        parents=parents,
        epilog="""
Examples:
  # Full read-only scan (CPU data + status + CIO/DM peek)
  oida fins 10.0.0.9

  # FINS/TCP instead of the UDP default
  oida fins 10.0.0.9 --transport tcp

  # Read a specific memory window
  oida fins 10.0.0.9 --read-words DM:100:10
  oida fins 10.0.0.9 --read-bits CIO:0:0:16

  # Non-default port
  oida fins 10.0.0.9 --port 9601
""",
    )

    add_target_argument(fins_parser)

    network = add_network_options(
        fins_parser,
        default_port=9600,
        default_timeout=5,
        port_help="FINS UDP/TCP port (default: 9600)",
        timeout_help="Transport timeout in seconds (default: 5)",
    )
    network.add_argument(
        "--transport",
        choices=["udp", "tcp"],
        default="udp",
        help="FINS transport (default: udp)",
    )

    # ========================================================================
    # Discovery Options
    # ========================================================================
    discovery_group = fins_parser.add_argument_group("Discovery Options")

    discovery_group.add_argument(
        "--read-words",
        metavar="AREA:ADDR[:COUNT]",
        help="Read words from a memory area (e.g. DM:100:10 reads DM100-109; "
        "COUNT defaults to 10, capped at 500)",
    )

    discovery_group.add_argument(
        "--read-bits",
        metavar="AREA:ADDR:BIT[:COUNT]",
        help="Read bits from a memory area (e.g. CIO:0:0:16; COUNT defaults to 16, capped at 256)",
    )

    # Standard dangerous options (--confirm only; FINS has no write ops and
    # no fuzz surface here).
    add_dangerous_options(fins_parser, include_fuzz=False)

    return fins_parser
