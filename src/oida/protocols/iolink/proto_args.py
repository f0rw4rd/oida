"""
Argument parser definition for IO-Link protocol

This module registers IO-Link-specific command-line arguments using the
central proto_args_factory functions for standard option groups.
"""

from oida.utils.proto_args_factory import (
    add_dangerous_options,
    add_network_options,
    add_target_argument,
    create_protocol_parser,
)


def proto_args(parser, parents):
    """Register IO-Link-specific arguments"""
    iolink_parser = create_protocol_parser(
        parser,
        name="iolink",
        help_text="IO-Link master HTTP/JSON scanner (port + device inventory, read-only)",
        description="Scan IO-Link masters over their engineering/IIoT HTTP interface. "
        "Enumerates ports and connected IO-Link devices (vendor, product, serial, "
        "process data). Read-only: master configuration and output data are never "
        "touched. Both field dialects are supported and auto-detected: iotcore "
        "(ifm IoT Core POST style) and rest (Balluff/Turck GET style).",
        parents=parents,
        epilog="""
Examples:
  # Auto-detect dialect, full port + device inventory (default)
  oida iolink 192.168.1.10

  # ifm IoT Core master on the default port
  oida iolink 192.168.1.10 --flavor iotcore

  # Balluff/Turck REST master
  oida iolink 192.168.1.10 --flavor rest --port 1088

  # Non-default port
  oida iolink 192.168.1.10 --port 8085

  # Export results
  oida iolink 192.168.1.10 -o ./results -f json
""",
    )

    # Standard target argument
    add_target_argument(iolink_parser)

    # Network Options (port + timeout) - ifm IoT Core default 80
    add_network_options(
        iolink_parser,
        default_port=80,
        default_timeout=10,
        port_help="Master port (default: 80; Balluff/Turck REST masters run 1088)",
        timeout_help="HTTP timeout in seconds (default: 10)",
    )
    # =========================================================================
    # Discovery Options
    # =========================================================================
    discovery_group = iolink_parser.add_argument_group("Discovery Options")

    discovery_group.add_argument(
        "--flavor",
        choices=["auto", "iotcore", "rest"],
        default="auto",
        help="Interface dialect: auto-detect (default), iotcore (ifm POST "
        "style), or rest (Balluff/Turck GET style)",
    )

    discovery_group.add_argument(
        "--device-detail",
        action="store_true",
        help="Show the full per-port table including unconnected ports "
        "(identity + pdin are always read for every connected port)",
    )

    # Standard dangerous options (--confirm only; the master interface has no
    # write surface in this scanner).
    add_dangerous_options(iolink_parser, include_fuzz=False)
