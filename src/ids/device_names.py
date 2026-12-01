"""A name beside each address, so the screens say who it is.

- The lab's devices: the names given to them (``device_names``, set from the
  dashboard or with ``set_name``), such as "Archer C6 router" for
  192.168.50.1.
- Internet addresses: the network that owns them, from iptoasn.com's list
  in the threat-intel database (tls_fingerprints.Intel.owner), such as
  "Google" or "Meta". That is who runs the server, not necessarily the app.

Nothing is fetched from the internet. An address with none of these has no
name.

Traffic that stays in the lab (``lan_traffic``) is named in the App /
Traffic column instead of beside its addresses: by its well-known port
("DHCP", "SSDP (UPnP)", "NetBIOS"), its protocol ("IGMP"), or what its
multicast or broadcast address is for ("mDNS", "Broadcast").
"""

from __future__ import annotations

import ipaddress
import sqlite3
from collections.abc import Iterable, Mapping
from contextlib import closing
from pathlib import Path
from typing import Any

TABLES = (
    """
    CREATE TABLE IF NOT EXISTS device_names (
        address TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        note TEXT,
        updated_ms INTEGER NOT NULL
    )
    """,
)
MAX_NAME = 60
MAX_NOTE = 300

# What the well-known multicast and broadcast addresses are for.
SPECIAL = {
    "0.0.0.0": "No address yet (DHCP)",
    "::": "No address yet (IPv6 setup)",
    "255.255.255.255": "Broadcast",
    "224.0.0.1": "All hosts (multicast)",
    "224.0.0.2": "All routers (multicast)",
    "224.0.0.22": "IGMP (multicast)",
    "224.0.0.251": "mDNS",
    "224.0.0.252": "LLMNR",
    "239.255.255.250": "SSDP (UPnP)",
    "ff02::1": "All nodes (IPv6 multicast)",
    "ff02::2": "All routers (IPv6 multicast)",
    "ff02::c": "SSDP (UPnP)",
    "ff02::16": "MLDv2 (IPv6 multicast)",
    "ff02::fb": "mDNS",
    "ff02::1:2": "DHCPv6 (multicast)",
    "ff02::1:3": "LLMNR",
}
# What the well-known ports of traffic in a network are for.
LAN_PORTS = {
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    123: "NTP",
    137: "NetBIOS",
    138: "NetBIOS",
    139: "NetBIOS",
    445: "SMB",
    546: "DHCPv6",
    547: "DHCPv6",
    1900: "SSDP (UPnP)",
    3702: "WS-Discovery",
    5353: "mDNS",
    5355: "LLMNR",
}
# Protocols named by themselves, whatever their address.
LAN_PROTOCOLS = {"igmp": "IGMP", "icmp": "ICMP", "ipv6-icmp": "ICMPv6", "icmpv6": "ICMPv6"}


def create_tables(conn: sqlite3.Connection) -> None:
    for statement in TABLES:
        conn.execute(statement)


def _address(value: Any) -> str | None:
    """The address written one way (IPv6 shortened), without a port."""
    text = str(value or "").strip()
    if not text:
        return None
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    elif text.count(":") == 1:
        text = text.split(":")[0]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def given_names(conn: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    """Every name given: {address: {name, note, updated_ms}}."""
    if not conn.execute(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'device_names'"
    ).fetchone()[0]:
        return {}
    return {
        address: {"name": name, "note": note, "updated_ms": updated}
        for address, name, note, updated in conn.execute(
            "SELECT address, name, note, updated_ms FROM device_names ORDER BY address"
        )
    }


def set_name(db_path: Path | str, address: Any, name: str | None, note: str | None = None, *, now_ms: int) -> None:
    """Names the device at ``address``; an empty name takes the name away."""
    found = _address(address)
    if found is None:
        raise ValueError("an IP address is needed")
    name = " ".join(str(name or "").split())[:MAX_NAME]
    note = " ".join(str(note or "").split())[:MAX_NOTE] or None
    with closing(sqlite3.connect(db_path, timeout=30)) as conn:
        create_tables(conn)
        if name:
            conn.execute(
                "INSERT INTO device_names (address, name, note, updated_ms) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(address) DO UPDATE SET name = excluded.name, note = excluded.note, "
                "updated_ms = excluded.updated_ms",
                (found, name, note, now_ms),
            )
        else:
            conn.execute("DELETE FROM device_names WHERE address = ?", (found,))
        conn.commit()


def _special(found: str) -> str | None:
    """What a multicast or broadcast address is for."""
    if found in SPECIAL:
        return SPECIAL[found]
    address = ipaddress.ip_address(found)
    if address.is_multicast:
        return "Multicast"
    if address.version == 4 and found.endswith(".255") and address.is_private:
        return "Broadcast (this network)"
    return None


def _local(found: str) -> bool:
    """An address that stays in the network: private, link-local,
    multicast, broadcast or none yet."""
    address = ipaddress.ip_address(found)
    return (
        address.is_private or address.is_link_local or address.is_multicast or address.is_unspecified
        or found == "255.255.255.255"
    )


def lan_traffic(protocol: Any, src: Any, src_port: Any, dst: Any, dst_port: Any) -> str | None:
    """What traffic that stays in the lab is, for the App / Traffic column:
    its protocol when that names it (IGMP, ICMP), else its well-known port
    (the destination's, then the source's), else what its multicast or
    broadcast address is for, else "Local traffic"; None when either end is
    on the internet."""
    source, destination = _address(src), _address(dst)
    if source is None or destination is None or not (_local(source) and _local(destination)):
        return None
    named = LAN_PROTOCOLS.get(str(protocol or "").strip().lower())
    if named:
        return named
    for port in (dst_port, src_port):
        try:
            if int(port) in LAN_PORTS:
                return LAN_PORTS[int(port)]
        except (TypeError, ValueError):
            continue
    return _special(destination) or _special(source) or "Local traffic"


def name_of(value: Any, given: Mapping[str, Mapping[str, Any]], intel: Any = None) -> dict[str, str] | None:
    """Who an address is: {name, kind}, ``kind`` "given" (a lab device's
    name) or "owner" (the network that owns an internet address); None when
    nothing names it (a multicast or broadcast address's use is in the App /
    Traffic column, ``lan_traffic``)."""
    found = _address(value)
    if found is None:
        return None
    if found in given:
        return {"name": given[found]["name"], "kind": "given"}
    if _local(found):
        return None
    owner = intel.owner(found) if intel is not None else None
    if owner and owner.get("name"):
        return {"name": str(owner["name"]), "kind": "owner"}
    return None


def names_of(
    values: Iterable[Any], given: Mapping[str, Mapping[str, Any]], intel: Any = None,
) -> dict[str, dict[str, str]]:
    """``name_of`` for each address, keyed as given, the unnamed left out."""
    found: dict[str, dict[str, str]] = {}
    for value in values:
        key = str(value or "")
        if key and key not in found:
            name = name_of(value, given, intel)
            if name:
                found[key] = name
    return found
