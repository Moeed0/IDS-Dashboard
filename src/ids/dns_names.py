"""The names devices looked up in DNS, to name the servers they then reach.

Suricata writes each DNS answer it sees to eve.json (event_type "dns",
type "response"): the name a device asked for and the addresses the answer
gave. The collector stores each (device, address, name) here
(``answers``, ``record_answers``), and the dashboard names an alert's
server by the name its device looked up for that address
(``names_by_dns``): a connection made by name nearly always follows the
lookup that gave its address.

Only lookups the IDS sees are here: a device using encrypted DNS (DNS over
TLS or HTTPS, such as Android's Private DNS) shows none. Nothing is fetched
from the internet.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Mapping
from typing import Any

from ids.time_utils import parse_suricata_timestamp, to_epoch_ms
from ids.tls_fingerprints import address

TABLES = (
    """
    CREATE TABLE IF NOT EXISTS dns_answers (
        client TEXT NOT NULL,
        address TEXT NOT NULL,
        name TEXT NOT NULL,
        first_seen INTEGER NOT NULL,
        last_seen INTEGER NOT NULL,
        answers INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (client, address, name)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_dns_answers_address ON dns_answers(address, last_seen)",
    "CREATE INDEX IF NOT EXISTS idx_dns_answers_last ON dns_answers(last_seen)",
)
# A lookup counts for connections up to a day after it (a connection, or
# the device's DNS cache, can last hours) and a minute before (the alert
# can be on a packet Suricata logged before the answer).
BEFORE_MS = 24 * 3600 * 1000
AFTER_MS = 60 * 1000
# Kept a day longer than the oldest stored alert.
KEEP_BEFORE_ALERTS_MS = BEFORE_MS
_ADDRESS_TYPES = ("A", "AAAA")
# Reverse lookups name addresses, not the sites at them.
_REVERSE = (".in-addr.arpa", ".ip6.arpa")


def create_tables(conn: sqlite3.Connection) -> None:
    for statement in TABLES:
        conn.execute(statement)


def _name(value: Any) -> str | None:
    text = str(value or "").strip().lower().rstrip(".")
    if not text or text.endswith(_REVERSE):
        return None
    return text


def answers(event: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The addresses a Suricata DNS answer gave, each with the name the
    device asked for: [{client, address, name, time_ms}]; [] for any other
    event."""
    if event.get("event_type") != "dns":
        return []
    dns = event.get("dns")
    if not isinstance(dns, Mapping) or dns.get("type") != "response":
        return []
    queries = dns.get("queries")
    asked = _name(queries[0].get("rrname")) if isinstance(queries, list) and queries and isinstance(queries[0], Mapping) else None
    # The device that asked is the one the answer went to.
    client = address(event.get("dest_ip"))
    if not asked or not client:
        return []
    try:
        time_ms = to_epoch_ms(parse_suricata_timestamp(str(event.get("timestamp"))))
    except (TypeError, ValueError, OSError, OverflowError):
        return []
    found: list[str] = []
    listed = dns.get("answers")
    if isinstance(listed, list):
        found = [
            item.get("rdata") for item in listed
            if isinstance(item, Mapping) and item.get("rrtype") in _ADDRESS_TYPES
        ]
    elif isinstance(dns.get("grouped"), Mapping):
        found = [value for kind in _ADDRESS_TYPES for value in dns["grouped"].get(kind) or []]
    seen = []
    for value in found:
        server = address(value)
        if server and server not in seen:
            seen.append(server)
    return [{"client": client, "address": server, "name": asked, "time_ms": time_ms} for server in seen]


def record_answers(conn: sqlite3.Connection, items: Iterable[Mapping[str, Any]]) -> int:
    """Adds the answers to ``dns_answers`` (the caller commits); how many."""
    rows = [(item["client"], item["address"], item["name"], item["time_ms"]) for item in items]
    conn.executemany(
        """
        INSERT INTO dns_answers (client, address, name, first_seen, last_seen, answers)
        VALUES (?, ?, ?, ?4, ?4, 1)
        ON CONFLICT (client, address, name) DO UPDATE SET
            first_seen = MIN(first_seen, excluded.first_seen),
            last_seen = MAX(last_seen, excluded.last_seen),
            answers = answers + 1
        """,
        rows,
    )
    return len(rows)


def prune(conn: sqlite3.Connection) -> int:
    """Removes the answers last given before any stored alert's (the caller
    commits); how many."""
    oldest = conn.execute("SELECT MIN(event_ts_utc) FROM alerts").fetchone()[0]
    if oldest is None:
        return 0
    return conn.execute(
        "DELETE FROM dns_answers WHERE last_seen < ?", (int(oldest) - KEEP_BEFORE_ALERTS_MS,)
    ).rowcount


def lookups(conn: sqlite3.Connection, addresses: Iterable[Any]) -> dict[str, list[tuple[str, str, int, int]]]:
    """The lookups that gave each of the addresses: {address: [(client,
    name, first_seen, last_seen)]}; an address no answer gave is left out."""
    wanted = sorted({found for found in (address(value) for value in addresses) if found})
    if not wanted or not conn.execute(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'dns_answers'"
    ).fetchone()[0]:
        return {}
    found: dict[str, list[tuple[str, str, int, int]]] = {}
    for client, server, name, first, last in conn.execute(
        f"SELECT client, address, name, first_seen, last_seen FROM dns_answers "
        f"WHERE address IN ({', '.join('?' for _ in wanted)})",
        wanted,
    ):
        found.setdefault(server, []).append((client, name, first, last))
    return found


def looked_up(
    looked: Mapping[str, list[tuple[str, str, int, int]]], client: Any, server: Any, time_ms: int | None,
) -> dict[str, Any] | None:
    """The name ``client`` looked up that gave ``server``, most recently
    before ``time_ms``: {site, client, time_ms}; None when it looked up none
    (another device's lookup of the same address isn't taken: one address
    can serve many sites)."""
    client, server = address(client), address(server)
    if not client or not server:
        return None
    best = None
    for asker, name, first, last in looked.get(server, ()):
        if asker != client:
            continue
        if time_ms is not None and (first > time_ms + AFTER_MS or last < time_ms - BEFORE_MS):
            continue
        # The lookup nearest before the alert: its last answer up to then.
        moment = last if time_ms is None else min(last, time_ms + AFTER_MS)
        if best is None or moment > best[0]:
            best = (moment, name)
    if best is None:
        return None
    return {"site": best[1], "client": client, "time_ms": best[0]}


def names_by_dns(
    addresses: tuple[Any, Any],
    looked: Mapping[str, list[tuple[str, str, int, int]]],
    time_ms: int | None,
    intel: Any,
) -> dict[str, Any] | None:
    """An alert named by the DNS lookup of its server, ``addresses`` its
    (destination, source): the server is the one its device looked up,
    either way round. Shaped as tls_fingerprints.connection_names, with
    ``by_dns`` (the device and when it looked the name up)."""
    destination, source = addresses
    for server, client in ((destination, source), (source, destination)):
        found = looked_up(looked, client, server, time_ms)
        if found:
            return {
                "fingerprint": None,
                "program": None,
                "site": found["site"],
                "service": ", ".join(intel.services(found["site"])) or None,
                "server": address(server),
                "by_dns": {"client": found["client"], "time_ms": found["time_ms"]},
            }
    return None
