"""DHCPv6 ports, multicast address and message/DUID type tables shared by the
active DHCPv6 server scanner and the passive DHCPv6 listener.
"""

# DHCPv6 constants
DHCPV6_CLIENT_PORT = 546


DHCPV6_SERVER_PORT = 547


DHCPV6_MULTICAST_ADDR = "ff02::1:2"  # All DHCP agents


# DHCPv6 message types
DHCPV6_MSG_TYPES = {
    1: "Solicit",
    2: "Advertise",
    3: "Request",
    4: "Confirm",
    5: "Renew",
    6: "Rebind",
    7: "Reply",
    8: "Release",
    9: "Decline",
    10: "Reconfigure",
    11: "Information-Request",
    12: "Relay-Forward",
    13: "Relay-Reply",
}


# DHCPv6 option code (only the one we request in the Solicit)
DHCPV6_OPT_DNS_SERVERS = 23


# DUID types (Device Unique Identifier)
DUID_TYPES = {
    1: "DUID-LLT",  # Link-layer + time
    2: "DUID-EN",  # Enterprise number
    3: "DUID-LL",  # Link-layer only
    4: "DUID-UUID",  # UUID-based
}
