"""A name beside each address, so the screens say who it is.

- The lab's devices: the names given to them (``device_names``, set from the
  dashboard or with ``set_name``), such as "Archer C6 router" for
  192.168.50.1.
- Multicast and broadcast addresses: what they are for, such as "mDNS" for
  224.0.0.251 or "SSDP (UPnP)" for 239.255.255.250.
- Internet addresses: the network that owns them, from iptoasn.com's list
  in the threat-intel database (tls_fingerprints.Intel.owner), such as
  "Google" or "Meta". That is who runs the server, not necessarily the app.

Nothing is fetched from the internet. An address with none of these has no
name.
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


def name_of(value: Any, given: Mapping[str, Mapping[str, Any]], intel: Any = None) -> dict[str, str] | None:
    """Who an address is: {name, kind}, ``kind`` "given" (a lab device's
    name), "special" (multicast or broadcast) or "owner" (the network that
    owns an internet address); None when nothing names it."""
    found = _address(value)
    if found is None:
        return None
    if found in given:
        return {"name": given[found]["name"], "kind": "given"}
    if found in SPECIAL:
        return {"name": SPECIAL[found], "kind": "special"}
    address = ipaddress.ip_address(found)
    if address.is_multicast:
        return {"name": "Multicast", "kind": "special"}
    if address.version == 4 and found.endswith(".255") and address.is_private:
        return {"name": "Broadcast (this network)", "kind": "special"}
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
