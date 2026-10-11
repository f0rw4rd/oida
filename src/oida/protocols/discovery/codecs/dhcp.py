"""DHCP ports and message-type constants shared by the active DHCP server
scanner and the passive DHCP listener.
"""

# DHCP ports
DHCP_CLIENT_PORT = 68


DHCP_SERVER_PORT = 67


# DHCP message types
DHCP_DISCOVER = 1


DHCP_OFFER = 2


DHCP_REQUEST = 3


DHCP_DECLINE = 4


DHCP_ACK = 5


DHCP_NAK = 6


DHCP_RELEASE = 7


DHCP_INFORM = 8


DHCP_MSG_NAMES = {
    1: "DISCOVER",
    2: "OFFER",
    3: "REQUEST",
    4: "DECLINE",
    5: "ACK",
    6: "NAK",
    7: "RELEASE",
    8: "INFORM",
}
