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
        help_text="IO-Link master ifm IoT Core scanner (EXPERIMENTAL, read-only)",
        description="Scan IO-Link masters over the ifm IoT Core HTTP/JSON interface. "
        "Reads the master identity (deviceinfo, devicetag), enumerates ports via "
        "gettree and the connected IO-Link devices (vendor ID, device ID, product "
        "name, serial, process data). Read-only: master configuration and output "
        "data are never touched. EXPERIMENTAL: built from the documented IoT Core "
        "API (ifm AL1331 operating instructions), not yet checked against a real "
        "device.",
        parents=parents,
        epilog="""
EXPERIMENTAL: only the ifm IoT Core API is supported, implemented from the
ifm documentation and not yet verified against a real master.

Examples:
  # Master identity + full port and device inventory
  oida iolink 192.168.1.10

  # Non-default port
  oida iolink 192.168.1.10 --port 8085

  # Per-port table including empty ports
  oida iolink 192.168.1.10 --device-detail

  # Export results
  oida iolink 192.168.1.10 -o ./results -f json
""",
    )

    # Standard target argument
    add_target_argument(iolink_parser)

    # Network Options (port + timeout) - IoT Core plain HTTP on 80
    add_network_options(
        iolink_parser,
        default_port=80,
        default_timeout=10,
        port_help="IoT Core HTTP port (default: 80)",
        timeout_help="HTTP timeout in seconds (default: 10)",
    )
    # =========================================================================
    # Discovery Options
    # =========================================================================
    discovery_group = iolink_parser.add_argument_group("Discovery Options")

    discovery_group.add_argument(
        "--device-detail",
        action="store_true",
        help="Show the full per-port table including unconnected ports "
        "(identity + pdin are always read for every connected port)",
    )

    # Standard dangerous options (--confirm only; the master interface has no
    # write surface in this scanner).
    add_dangerous_options(iolink_parser, include_fuzz=False)
