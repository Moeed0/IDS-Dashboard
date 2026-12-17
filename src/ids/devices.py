"""One lab device on one page (GET /device): the devices to choose from,
and for the one chosen, over the window, its alerts (each rule, how many
were from it and to it), its activity (alerts per step, by engine, and
every address it talked to, the most alerts first), its apps (as Snort's
OpenAppID named its connections, and the programs its TLS fingerprints
name, each with its alerts or connections and the minutes it was in use:
with an alert, or with a connection opened), the
services it reached (by the sites its TLS connections
named, each with when it last reached one and the minutes it reached one
in) and the TLS fingerprints it used (ids/tls_fingerprints.py).

A device is a lab IPv4 address: one that stays in the network (private or
link-local), never a multicast or broadcast one. IPv6 addresses are left
out: the lab's devices are listed by their IPv4 addresses, and their IPv6
link-local ones only listed them a second time. Everything is read from
the stored alerts and fingerprints; nothing is fetched."""

from __future__ import annotations

import ipaddress
import sqlite3
from collections.abc import Sequence
from contextlib import closing
from pathlib import Path
from typing import Any

from ids.combined_detections import WINDOW_LENGTHS
from ids.config import KNOWN_ENGINES
from ids.device_names import given_names, names_of
from ids.dashboard_data import address_spellings, rule_name
from ids.tls_fingerprints import MINUTE_MS, Intel, address, fingerprint_list
from ids.uptime import off_during

# A chart step for each window: the smallest of these that gives at most
# CHART_POINTS steps (5 minutes: 10 s; 1 day: 30 min; 7 days: 3 h).
CHART_STEPS_MS = tuple(
    seconds * 1000
    for seconds in (10, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600)
)
CHART_POINTS = 60
# How many rules and apps are listed (every address it talked to is: 630
# for the phone's week, 16 Dec 2026).
RULES_SHOWN = 100
APPS_SHOWN = 30
# Up to this many alerts in the window, the device list reads them by
# time; past it, it counts each address from its own index, which holds
# every stored alert in about 12 MB (a day of alerts read by time took
# 0.2 s, the index 0.02 s).
LIST_BY_TIME_UP_TO = 5000
# A device's alerts in the window: what its page is counted from, all of it
# in the address indexes (ids/schema.py), so the alerts themselves (about
# 2 KB each) are not read; a rule's message is read from its newest alert.
DEVICE_COLUMNS = "id, engine, gid, sid, rev, src_addr, dst_addr, event_ts_utc, app"


def is_device(value: Any) -> bool:
    """A lab device's address: IPv4, private or link-local, not multicast,
    broadcast or unspecified."""
    text = str(value or "").strip()
    try:
        address = ipaddress.IPv4Address(text)
    except ValueError:
        return False
    if address.is_multicast or address.is_unspecified or address.is_loopback:
        return False
    if text.endswith(".255"):
        return False
    return address.is_private or address.is_link_local


def _short(value: Any) -> str:
    """An address in its short form (IPv6 is stored written out in full)."""
    return str(ipaddress.ip_address(str(value).strip()))


def _is_address(value: Any) -> bool:
    try:
        ipaddress.ip_address(str(value or "").strip())
    except ValueError:
        return False
    return True


def chart_step_ms(window_ms: int) -> int:
    for step in CHART_STEPS_MS:
        if window_ms / step <= CHART_POINTS:
            return step
    return CHART_STEPS_MS[-1]


def _engine_list(engines: Sequence[str]) -> tuple[str, dict[str, Any]]:
    names = {f"engine{index}": engine for index, engine in enumerate(engines)}
    return f"engine IN ({', '.join(':' + name for name in names)})", names


def _device_list(
    conn: sqlite3.Connection, since_ms: int, engines: Sequence[str], fingerprinted: Sequence[str],
    given: dict[str, Any],
) -> list[dict[str, Any]]:
    """The lab devices with alerts in the window, a TLS fingerprint or a
    name, the most alerts first."""
    engine_sql, engine_names = _engine_list(engines)
    values = {"since": since_ms, **engine_names}
    in_window = conn.execute(
        f"SELECT COUNT(*) FROM alerts WHERE event_ts_utc >= :since AND {engine_sql}", values
    ).fetchone()[0]
    # Many alerts: each side from its own index (address, engine, time),
    # without reading the alerts. The "+" keeps SQLite from going by time,
    # which it does when left to choose.
    by_index = "+" if in_window > LIST_BY_TIME_UP_TO else ""
    alerts: dict[str, int] = {}
    for column in ("src_addr", "dst_addr"):
        for endpoint, count in conn.execute(
            f"""
            SELECT {column}, COUNT(*) FROM alerts
            WHERE {by_index}event_ts_utc >= :since AND {by_index}{engine_sql}
            GROUP BY {column}
            """,
            values,
        ):
            if is_device(endpoint):
                key = _short(endpoint)
                alerts[key] = alerts.get(key, 0) + count
    found = set(alerts) | {_short(address) for address in [*fingerprinted, *given] if is_device(address)}
    who = names_of(found, given)
    return sorted(
        (
            {"address": address, "alerts": alerts.get(address, 0)}
            | ({"name": who[address]} if address in who else {})
            for address in found
        ),
        key=lambda device: (-device["alerts"], _sort_key(device["address"])),
    )


def _sort_key(text: str) -> tuple[int, int]:
    address = ipaddress.ip_address(text)
    return address.version, int(address)


def device_screen(
    db_path: Path | str,
    address: str = "",
    *,
    length: str,
    now_ms: int,
    engines: Sequence[str] = KNOWN_ENGINES,
    intel_db: Path | str | None = None,
    off_periods: Sequence[tuple[int, int]] = (),
) -> dict[str, Any]:
    """The lab devices (``devices``) and, when ``address`` is one, all
    about it over the ``length`` before ``now_ms`` (``device``). ValueError
    when ``address`` is not a lab device's address."""
    address = address.strip()
    if address:
        try:
            address = str(ipaddress.ip_address(address))
        except ValueError:
            raise ValueError("address must be a lab device's IPv4 address, like 192.168.50.165") from None
        if not is_device(address):
            raise ValueError("address must be a lab device's IPv4 address, like 192.168.50.165")
    window_ms = int(WINDOW_LENGTHS[length].total_seconds() * 1000)
    since_ms = now_ms - window_ms
    fingerprints = fingerprint_list(db_path, intel_db)["fingerprints"]
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=30)) as conn:
        given = given_names(conn)
        devices = _device_list(conn, since_ms, engines, [row["device"] for row in fingerprints], given)
        device = (
            _device(conn, address, since_ms, now_ms, engines, given, intel_db, off_periods)
            if address else None
        )
        used = _minutes_used(conn, address, since_ms, now_ms) if device is not None else {}
    if device is not None:
        # The fingerprints it used in the window, the newest first.
        device["fingerprints"] = [
            row for row in fingerprints
            if is_device(row["device"]) and _short(row["device"]) == address and (row["last_seen_ms"] or 0) >= since_ms
        ]
        device["app_minutes"] = program_minutes(device["fingerprints"], used)
        device["app_connections"] = program_connections(device["fingerprints"], used)
    return {
        "length": length,
        "start_ms": since_ms,
        "end_ms": now_ms,
        "devices": devices,
        "device": device,
    }


def _device(
    conn: sqlite3.Connection,
    address: str,
    since_ms: int,
    now_ms: int,
    engines: Sequence[str],
    given: dict[str, Any],
    intel_db: Path | str | None,
    off_periods: Sequence[tuple[int, int]],
) -> dict[str, Any]:
    engine_sql, engine_names = _engine_list(engines)
    spellings = address_spellings(address)
    stored = f"({', '.join(':' + name for name in spellings)})"
    values = {"since": since_ms, "until": now_ms, **spellings, **engine_names}
    # Its alerts, from it or to it, read once into a table of this
    # connection's own that everything below is counted from: each side
    # from its own address index alone, which holds all of DEVICE_COLUMNS.
    # Asked for both sides at once, SQLite read every alert in the window
    # by time, and did so for each count.
    in_window = f"event_ts_utc >= :since AND event_ts_utc <= :until AND {engine_sql}"
    conn.execute("PRAGMA temp_store = MEMORY")
    conn.execute("DROP TABLE IF EXISTS temp.device_alerts")
    conn.execute(f"CREATE TEMP TABLE device_alerts ({DEVICE_COLUMNS})")
    conn.execute(
        f"""
        INSERT INTO temp.device_alerts
        SELECT {DEVICE_COLUMNS} FROM alerts
        WHERE src_addr IN {stored} AND {in_window}
        UNION ALL
        SELECT {DEVICE_COLUMNS} FROM alerts
        WHERE dst_addr IN {stored} AND (src_addr IS NULL OR src_addr NOT IN {stored}) AND {in_window}
        """,
        values,
    )
    mine = "FROM temp.device_alerts"

    totals = {engine: {"alerts": 0, "from": 0, "to": 0} for engine in engines}
    first_ms = last_ms = None
    for engine, count, sent, received, first, last in conn.execute(
        f"""
        SELECT engine, COUNT(*), SUM(src_addr IN {stored}), SUM(dst_addr IN {stored}),
               MIN(event_ts_utc), MAX(event_ts_utc)
        {mine}
        GROUP BY engine
        """,
        values,
    ):
        totals[engine] = {"alerts": count, "from": sent or 0, "to": received or 0}
        first_ms = first if first_ms is None else min(first_ms, first)
        last_ms = last if last_ms is None else max(last_ms, last)

    grouped = conn.execute(
        f"""
        SELECT engine, gid, sid, rev, MAX(id), COUNT(*) AS alerts,
               SUM(src_addr IN {stored}), SUM(dst_addr IN {stored}), MAX(event_ts_utc)
        {mine}
        GROUP BY engine, gid, sid, rev
        ORDER BY alerts DESC, engine, gid, sid, rev
        LIMIT {RULES_SHOWN}
        """,
        values,
    ).fetchall()
    # Each rule's message, from its newest alert: one alert read a rule.
    newest = [row[4] for row in grouped]
    messages = dict(
        conn.execute(f"SELECT id, msg FROM alerts WHERE id IN ({', '.join('?' * len(newest))})", newest)
    ) if newest else {}
    rules = [
        {
            "engine": engine,
            "rule": rule_name(gid, sid),
            "gid": gid,
            "sid": sid,
            "rev": rev,
            "message": str(messages.get(newest_id) or "").strip(),
            "alerts": count,
            "from": sent or 0,
            "to": received or 0,
            # When its newest alert was.
            "last_ms": last,
        }
        for engine, gid, sid, rev, newest_id, count, sent, received, last in grouped
    ]

    step_ms = chart_step_ms(now_ms - since_ms)
    start_ms = since_ms // step_ms * step_ms
    per_step = {
        (engine, step): count
        for engine, step, count in conn.execute(
            f"""
            SELECT engine, event_ts_utc / :step * :step AS step_start, COUNT(*)
            {mine}
            GROUP BY engine, step_start
            """,
            {**values, "step": step_ms},
        )
    }
    steps = range(start_ms, now_ms + 1, step_ms)

    peers = conn.execute(
        f"""
        SELECT CASE WHEN src_addr IN {stored} THEN dst_addr ELSE src_addr END AS peer,
               COUNT(*) AS alerts
        {mine}
        GROUP BY peer
        ORDER BY alerts DESC, peer
        """,
        values,
    ).fetchall()
    # IPv6 in its short form, as the names are kept.
    peers = [(_short(peer) if _is_address(peer) else peer, count) for peer, count in peers]

    apps = conn.execute(
        f"""
        SELECT app, COUNT(*) AS alerts, MAX(event_ts_utc), COUNT(DISTINCT event_ts_utc / {MINUTE_MS})
        {mine} WHERE app IS NOT NULL AND TRIM(app) != ''
        GROUP BY app
        ORDER BY alerts DESC, app
        LIMIT {APPS_SHOWN}
        """,
        values,
    ).fetchall()

    intel = Intel(intel_db)
    try:
        who = names_of([address, *(peer for peer, _ in peers)], given, intel)
        services = _services(conn, stored, values, intel)
    finally:
        intel.close()

    return {
        "address": address,
        **({"name": who[address]} if address in who else {}),
        "totals": totals,
        "first_ms": first_ms,
        "last_ms": last_ms,
        "rules": rules,
        "chart": {
            "start_ms": start_ms,
            "step_ms": step_ms,
            "alerts": {engine: [per_step.get((engine, step), 0) for step in steps] for engine in engines},
            "off": off_during(list(off_periods), since_ms, now_ms),
        },
        "peers": [
            {"address": peer, "alerts": count} | ({"name": who[peer]} if peer in who else {})
            for peer, count in peers
        ],
        # Each with when its newest alert was, and in how many minutes it had one.
        "apps": [
            {"name": str(app).strip(), "alerts": count, "last_ms": last, "minutes": minutes}
            for app, count, last, minutes in apps
        ],
        "services": services,
    }


def _services(
    conn: sqlite3.Connection, stored: str, values: dict[str, Any], intel: Intel
) -> list[dict[str, Any]]:
    """The services whose sites (SNI) it last reached in the window, each
    once, with when it last reached one of them and in how many minutes of
    the window it reached one (None in a database from before the collector
    kept them, 17 Dec 2026), the newest first (by name at the same time);
    the sites of no known service under their domain (``site_domain``), each
    domain once, as one more with ``domain`` true and its sites in
    ``sites``. None in a database from before the collector kept each
    device's sites."""
    if not conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'tls_device_sites'"
    ).fetchone():
        return []
    last = dict(
        conn.execute(
            f"""
            SELECT site, MAX(last_seen) FROM tls_device_sites
            WHERE device IN {stored} AND last_seen >= :since
            GROUP BY site
            """,
            values,
        ).fetchall()
    )
    minutes = _site_minutes(conn, stored, values)

    def in_use(sites: list[str]) -> int | None:
        if minutes is None:
            return None
        return len(set().union(*(minutes.get(site, set()) for site in sites)))

    services = []
    domains: dict[str, list[str]] = {}
    for group in intel.grouped(last):
        if group["name"]:
            services.append({
                "name": group["name"],
                "last_ms": max(last[site] for site in group["sites"]),
                "minutes": in_use(group["sites"]),
            })
        else:
            for site in group["sites"]:
                domains.setdefault(site_domain(site), []).append(site)
    services += [
        {
            "name": domain,
            "last_ms": max(last[site] for site in sites),
            "minutes": in_use(sites),
            "domain": True,
            "sites": sorted(sites),
        }
        for domain, sites in domains.items()
    ]
    return sorted(services, key=lambda service: (-service["last_ms"], service["name"]))


# Second-level names a country's domains are registered under
# ("daraz.com.pk", "bbc.co.uk"), which keep a third label in ``site_domain``.
_SECOND_LEVELS = frozenset({"ac", "co", "com", "edu", "go", "gob", "gov", "mil", "ne", "net", "nic", "or", "org"})


def site_domain(site: str) -> str:
    """The domain a site (SNI) belongs to, for the sites of no known service:
    its last two labels, or three under a country's second level
    ("digitalapp.meezanbank.com" gives "meezanbank.com", "x.daraz.com.pk"
    "daraz.com.pk"); an address is kept whole."""
    site = site.lower().rstrip(".")
    if address(site) is not None:
        return site
    labels = site.split(".")
    keep = 3 if len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in _SECOND_LEVELS else 2
    return ".".join(labels[-keep:])


def _site_minutes(conn: sqlite3.Connection, stored: str, values: dict[str, Any]) -> dict[str, set[int]] | None:
    """The minutes in the window the device reached each site in; None in a
    database from before the collector kept them (17 Dec 2026)."""
    if not conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'tls_site_minutes'"
    ).fetchone():
        return None
    found: dict[str, set[int]] = {}
    for site, minute in conn.execute(
        f"""
        SELECT site, minute FROM tls_site_minutes
        WHERE minute >= :first_minute AND minute <= :last_minute AND device IN {stored}
        """,
        {**values, "first_minute": values["since"] // MINUTE_MS, "last_minute": values["until"] // MINUTE_MS},
    ):
        found.setdefault(site, set()).add(minute)
    return found


def _minutes_used(
    conn: sqlite3.Connection, address: str, since_ms: int, now_ms: int,
) -> dict[str, dict[int, int | None]]:
    """For each fingerprint the device used, the minutes in the window it
    opened a connection in, each with how many it opened (None: a minute
    from before the collector counted them, 16 Dec 2026); none in a
    database from before the collector kept the minutes (14 Dec 2026)."""
    columns = {row[1] for row in conn.execute("PRAGMA table_info(tls_fingerprint_minutes)")}
    if not columns:
        return {}
    # Not counted yet while the collector, which adds the counts, has not
    # started since they were added.
    opened = "connections" if "connections" in columns else "NULL"
    spellings = address_spellings(address)
    stored = f"({', '.join(':' + name for name in spellings)})"
    used: dict[str, dict[int, int | None]] = {}
    for fingerprint, minute, connections in conn.execute(
        f"""
        SELECT fingerprint, minute, {opened} FROM tls_fingerprint_minutes
        WHERE minute >= :first AND minute <= :last AND device IN {stored}
        """,
        {"first": since_ms // MINUTE_MS, "last": now_ms // MINUTE_MS, **spellings},
    ):
        used.setdefault(fingerprint, {})[minute] = connections
    return used


def _program(row: dict[str, Any]) -> str | None:
    """The program a fingerprint names: the name given in the lab, else the
    threat-intel database's."""
    return row.get("app") or (row.get("known_app") or {}).get("name")


def program_minutes(fingerprints: Sequence[dict[str, Any]], used: dict[str, dict[int, int | None]]) -> dict[str, int]:
    """For each program its fingerprints name (the name given in the lab,
    else the threat-intel database's), how many minutes it was in use: the
    minutes any of its fingerprints opened a connection in, each once."""
    programs: dict[str, set[int]] = {}
    for row in fingerprints:
        program = _program(row)
        if program and row["fingerprint"] in used:
            programs.setdefault(program, set()).update(used[row["fingerprint"]].keys())
    return {program: len(minutes) for program, minutes in programs.items()}


def program_connections(
    fingerprints: Sequence[dict[str, Any]], used: dict[str, dict[int, int | None]],
) -> dict[str, int]:
    """For each program its fingerprints name, how many connections they
    opened in the window, when that is known: each of its fingerprints used
    in the window (``fingerprints``) has its minutes there, every one
    counted (since 16 Dec 2026). A program whose count is not known is left
    out."""
    totals: dict[str, int | None] = {}
    for row in fingerprints:
        program = _program(row)
        if not program:
            continue
        # A fingerprint last used in the window without a minute there was
        # used before the minutes were kept.
        counts = list(used.get(row["fingerprint"], {}).values()) or [None]
        before = totals.get(program, 0)
        totals[program] = None if before is None or None in counts else before + sum(counts)
    return {program: total for program, total in totals.items() if total is not None}
