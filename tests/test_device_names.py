from __future__ import annotations

import sqlite3

import pytest

from ids.device_names import given_names, name_of, names_of, set_name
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
    assert name_of("224.0.0.251", given)["name"] == "mDNS"
    assert name_of("ff02::c", given)["name"] == "SSDP (UPnP)"
    # Snort writes IPv6 in full: the same name.
    assert name_of("ff02:0000:0000:0000:0000:0000:0000:000c", given)["name"] == "SSDP (UPnP)"
    assert name_of("fe80:0000:0000:0000:0000:0000:0000:0001", given)["name"] == "Router (IPv6)"
    assert name_of("0000:0000:0000:0000:0000:0000:0000:0000", given)["name"] == "No address yet (IPv6 setup)"
    assert name_of("239.1.2.3", given) == {"name": "Multicast", "kind": "special"}
    assert name_of("192.168.50.255", given)["name"] == "Broadcast (this network)"
    assert name_of("142.250.181.142", given, _Owners()) == {"name": "Google", "kind": "owner"}
    # A lab device without a name, or no address: none.
    assert name_of("192.168.50.77", given, _Owners()) is None
    assert name_of("", given) is None
    assert names_of(["192.168.50.165", "192.168.50.77", "224.0.0.251"], given) == {
        "192.168.50.165": {"name": "Samsung phone", "kind": "given"},
        "224.0.0.251": {"name": "mDNS", "kind": "special"},
    }

    # An empty name takes it away; a non-address is refused.
    set_name(db, "192.168.50.165", "", now_ms=4)
    with sqlite3.connect(db) as conn:
        assert "192.168.50.165" not in given_names(conn)
    with pytest.raises(ValueError):
        set_name(db, "not an address", "x", now_ms=5)
