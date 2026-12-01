from __future__ import annotations

import sqlite3

import pytest

from ids.device_names import given_names, lan_traffic, name_of, names_of, set_name
from test_tls_fingerprints import _database


class _Owners:
    def owner(self, address):
        return {"name": "Google"} if address == "142.250.181.142" else None


def test_each_address_gets_a_name_when_something_says_who_it_is(tmp_path):
    db = _database(tmp_path)
    set_name(db, "192.168.50.1", "  Archer C6   router ", "main router", now_ms=1)
    set_name(db, "192.168.50.165", "Samsung phone", now_ms=2)
    set_name(db, "fe80:0000::0001", "Router (IPv6)", now_ms=3)
    with sqlite3.connect(db) as conn:
        given = given_names(conn)
    assert given["192.168.50.1"] == {"name": "Archer C6 router", "note": "main router", "updated_ms": 1}
    assert "fe80::1" in given

    assert name_of("192.168.50.1", given) == {"name": "Archer C6 router", "kind": "given"}
    # Snort writes IPv6 in full: the same name.
    assert name_of("fe80:0000:0000:0000:0000:0000:0000:0001", given)["name"] == "Router (IPv6)"
    assert name_of("142.250.181.142", given, _Owners()) == {"name": "Google", "kind": "owner"}
    # Multicast and broadcast addresses aren't named beside them: their
    # traffic is named in the App / Traffic column (lan_traffic).
    for special in ("224.0.0.251", "ff02::c", "239.1.2.3", "192.168.50.255", "255.255.255.255", "0.0.0.0"):
        assert name_of(special, given, _Owners()) is None
    # A lab device without a name, or no address: none.
    assert name_of("192.168.50.77", given, _Owners()) is None
    assert name_of("", given) is None
    assert names_of(["192.168.50.165", "192.168.50.77", "224.0.0.251"], given) == {
        "192.168.50.165": {"name": "Samsung phone", "kind": "given"},
    }

    # An empty name takes it away; a non-address is refused.
    set_name(db, "192.168.50.165", "", now_ms=4)
    with sqlite3.connect(db) as conn:
        assert "192.168.50.165" not in given_names(conn)
    with pytest.raises(ValueError):
        set_name(db, "not an address", "x", now_ms=5)


def test_traffic_that_stays_in_the_lab_is_named_by_its_port_protocol_or_address():
    # Its protocol, else its port (the destination's, then the source's).
    assert lan_traffic("IGMP", "192.168.50.1", None, "239.255.255.250", None) == "IGMP"
    assert lan_traffic("IPv6-ICMP", "fe80::1", None, "ff02::2", None) == "ICMPv6"
    assert lan_traffic("UDP", "192.168.50.11", 40000, "239.255.255.250", 1900) == "SSDP (UPnP)"
    assert lan_traffic("UDP", "192.168.50.11", 40000, "239.255.255.250", 3702) == "WS-Discovery"
    assert lan_traffic("UDP", "0.0.0.0", 68, "255.255.255.255", 67) == "DHCP"
    assert lan_traffic("UDP", "192.168.50.1", 53, "192.168.50.143", 53848) == "DNS"
    assert lan_traffic("UDP", "ff02:0000:0000:0000:0000:0000:0000:00fb", 5353, "fe80::2", 5353) == "mDNS"
    # Else what its multicast or broadcast address is for, else local.
    assert lan_traffic("UDP", "192.168.50.1", 29810, "255.255.255.255", 29810) == "Broadcast"
    assert lan_traffic("UDP", "192.168.50.1", 20002, "192.168.50.255", 20002) == "Broadcast (this network)"
    assert lan_traffic("UDP", "192.168.50.1", 50000, "224.0.0.251", 50000) == "mDNS"
    assert lan_traffic("UDP", "192.168.50.11", 36796, "192.168.50.1", 58752) == "Local traffic"
    # Not when either end is on the internet, or without an address.
    assert lan_traffic("UDP", "192.168.50.143", 50000, "142.250.181.14", 53) is None
    assert lan_traffic("UDP", None, None, "239.255.255.250", 1900) is None
