"""Unit tests for pinning networkd DHCP leases (tools/lab/net.py).

The JSON shapes are captured from systemd 257 (networkctl --json=short status)
with a real lease taken over a veth pair.
"""

import pytest

from tools.lab import LabError, net
from tools.lab.net import Lease, leases_from_status, merge, parse_dropin, render_dropin

# A dynamic lease: HardwareAddress padded to 16 bytes.
DYNAMIC = {
    "ClientId": [1, 2, 0, 0, 170, 187, 204],
    "Address": [10, 99, 99, 58],
    "Hostname": "leaseprobe",
    "HardwareAddressType": 1,
    "HardwareAddressLength": 6,
    "HardwareAddress": [2, 0, 0, 170, 187, 204] + [0] * 10,
    "ExpirationUSec": 4941159284029,
}
# A static lease: networkd reports a zero hardware address.
STATIC = {
    "ClientId": [1, 2, 0, 0, 170, 187, 205],
    "Address": [10, 99, 99, 60],
    "HardwareAddress": [0] * 6,
}


def _status(**server):
    return {"NetworkFile": "/etc/systemd/network/10-knx.network", "DHCPServer": server}


def test_padded_hardware_address_is_cut_to_its_length():
    dynamic, static = leases_from_status(_status(Leases=[DYNAMIC]))
    assert dynamic == [Lease("02:00:00:aa:bb:cc", "10.99.99.58", "leaseprobe")]
    assert static == []


def test_zero_hardware_address_falls_back_to_client_id():
    _dynamic, static = leases_from_status(_status(StaticLeases=[STATIC]))
    assert static == [Lease("02:00:00:aa:bb:cd", "10.99.99.60")]


def test_no_leases():
    assert leases_from_status(_status(PoolOffset=100, PoolSize=100)) == ([], [])
    assert leases_from_status({}) == ([], [])


def test_render_parse_roundtrip_sorted_by_address():
    leases = [
        Lease("aa:00:00:00:00:02", "192.168.1.120", "knx-gw"),
        Lease("aa:00:00:00:00:01", "192.168.1.101"),
    ]
    text = render_dropin(leases)
    assert text.index("192.168.1.101") < text.index("192.168.1.120")
    assert "[DHCPServerStaticLease]\n# knx-gw\nMACAddress=aa:00:00:00:00:02" in text
    by_address = sorted(parse_dropin(text), key=lambda x: x.address)
    assert by_address == sorted(leases, key=lambda x: x.address)


def test_merge_never_moves_an_existing_pin():
    pinned = [Lease("aa:00:00:00:00:01", "192.168.1.101")]
    dynamic = [
        Lease("aa:00:00:00:00:01", "192.168.1.150"),  # same MAC, new address: keep the pin
        Lease("aa:00:00:00:00:09", "192.168.1.101"),  # address pinned to another MAC
        Lease("aa:00:00:00:00:02", "192.168.1.120", "knx-gw"),
    ]
    leases, new = merge(pinned, dynamic)
    assert new == [Lease("aa:00:00:00:00:02", "192.168.1.120", "knx-gw")]
    assert leases == pinned + new


def test_pin_leases_writes_dropin_via_sudo_and_reloads(tmp_path, monkeypatch):
    network = tmp_path / "10-knx.network"
    status = {"NetworkFile": str(network), "DHCPServer": {"Leases": [DYNAMIC]}}
    monkeypatch.setattr(net, "read_status", lambda iface: status)
    sudo = []
    monkeypatch.setattr(net, "_sudo", lambda *cmd, stdin=None: sudo.append((cmd, stdin)))

    dropin, new, content = net.pin_leases("enxlab")

    assert dropin == tmp_path / "10-knx.network.d" / "50-static-leases.conf"
    assert [lease.address for lease in new] == ["10.99.99.58"]
    assert [cmd for cmd, _ in sudo] == [
        ("mkdir", "-p", str(dropin.parent)),
        ("tee", str(dropin)),
        ("networkctl", "reload"),
    ]
    assert sudo[1][1] == content


def test_pin_leases_dry_run_and_already_pinned_write_nothing(tmp_path, monkeypatch):
    network = tmp_path / "10-knx.network"
    dropin = tmp_path / "10-knx.network.d" / "50-static-leases.conf"
    dropin.parent.mkdir()
    dropin.write_text(render_dropin([Lease("02:00:00:aa:bb:cc", "10.99.99.58")]))
    status = {"NetworkFile": str(network), "DHCPServer": {"Leases": [DYNAMIC]}}
    monkeypatch.setattr(net, "read_status", lambda iface: status)
    monkeypatch.setattr(net, "_sudo", lambda *a, **k: pytest.fail("must not write"))

    assert net.pin_leases("enxlab")[1] == []  # already pinned
    dropin.unlink()
    assert len(net.pin_leases("enxlab", dry_run=True)[1]) == 1


def test_unmanaged_interface_is_a_lab_error():
    with pytest.raises(LabError, match="not managed by systemd-networkd"):
        net.network_file({"Name": "eth9"})
