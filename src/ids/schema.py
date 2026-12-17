from __future__ import annotations

import sqlite3
from pathlib import Path

from ids.snort_tls import create_tables as create_snort_tls_tables
from ids.device_names import create_tables as create_device_name_tables
from ids.dns_names import create_tables as create_dns_tables
from ids.tls_check import create_tables as create_tls_check_tables
from ids.tls_fingerprints import create_tables as create_fingerprint_tables
from ids.uids import assign_uids


ALERT_BASE_COLUMNS = {
    "timestamp": "TEXT",
    "rule": "TEXT",
    "classification": "TEXT",
    "priority": "INTEGER",
    "protocol": "TEXT",
    "src": "TEXT",
    "dst": "TEXT",
    "snort_rule": "TEXT",
    "iface": "TEXT",
    "service": "TEXT",
    "src_addr": "TEXT",
    "src_port": "INTEGER",
    "dst_addr": "TEXT",
    "dst_port": "INTEGER",
    "direction": "TEXT",
    "pkt_len": "INTEGER",
    "action": "TEXT",
    "msg": "TEXT",
    "gid": "INTEGER",
    "sid": "INTEGER",
    "rev": "INTEGER",
    "ttl": "INTEGER",
    "tos": "INTEGER",
    "tcp_flags": "TEXT",
    "icmp_type": "INTEGER",
    "icmp_code": "INTEGER",
    "client_pkts": "INTEGER",
    "client_bytes": "INTEGER",
    "server_pkts": "INTEGER",
    "server_bytes": "INTEGER",
    "raw_json": "TEXT",
}


ALERT_PHASE1_COLUMNS = {
    "engine": "TEXT",
    "event_ts_utc": "INTEGER",
    "flow_id": "TEXT",
    "community_id": "TEXT",
    "severity": "INTEGER",
    "rule_key": "TEXT",
    "correlation_group_id": "TEXT",
    "event_hash": "TEXT",
    # The alert's 6-character UID, as its number (ids/uids.py).
    "uid": "INTEGER",
    # The application OpenAppID named for the flow (Snort's app_id, like
    # "HTTP" or "IGMP"); Suricata has no such field: NULL.
    "app": "TEXT",
}


def _table_columns(
    conn: sqlite3.Connection,
    table: str,
) -> set[str]:
    allowed_tables = {"alerts"}

    if table not in allowed_tables:
        raise ValueError(f"Unsupported table: {table}")

    rows = conn.execute(
        f"PRAGMA table_info({table})"
    ).fetchall()

    return {row[1] for row in rows}


def _create_tables(conn: sqlite3.Connection) -> None:
    # The alert archive's day files and their sizes, recorded in the
    # transaction that deletes their alerts (ids/alert_archive.py).
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS alert_archive_files (
            name TEXT PRIMARY KEY,
            size INTEGER NOT NULL
        )
        """
    )
    # A packets table of an early design was never written to: gone, with
    # its index.
    conn.execute("DROP TABLE IF EXISTS packets")

    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            rule TEXT,
            classification TEXT,
            priority INTEGER,
            protocol TEXT,
            src TEXT,
            dst TEXT,
            snort_rule TEXT,
            iface TEXT,
            service TEXT,
            src_addr TEXT,
            src_port INTEGER,
            dst_addr TEXT,
            dst_port INTEGER,
            direction TEXT,
            pkt_len INTEGER,
            action TEXT,
            msg TEXT,
            gid INTEGER,
            sid INTEGER,
            rev INTEGER,
            ttl INTEGER,
            tos INTEGER,
            tcp_flags TEXT,
            icmp_type INTEGER,
            icmp_code INTEGER,
            client_pkts INTEGER,
            client_bytes INTEGER,
            server_pkts INTEGER,
            server_bytes INTEGER,
            raw_json TEXT,
            engine TEXT,
            event_ts_utc INTEGER,
            flow_id TEXT,
            community_id TEXT,
            severity INTEGER,
            rule_key TEXT,
            correlation_group_id TEXT,
            event_hash TEXT,
            uid INTEGER,
            app TEXT
        )
        """
    )


def _add_missing_columns(
    conn: sqlite3.Connection,
    table: str,
    definitions: dict[str, str],
) -> None:
    existing = _table_columns(conn, table)

    for column, definition in definitions.items():
        if column not in existing:
            conn.execute(
                f"ALTER TABLE {table} "
                f"ADD COLUMN {column} {definition}"
            )


def _create_manual_correlation_guards(conn: sqlite3.Connection) -> None:
    """Permit only groups explicitly created by the manual correlation UI."""
    conn.execute(
        """
        CREATE TRIGGER IF NOT EXISTS trg_manual_group_insert
        BEFORE INSERT ON alerts
        WHEN NEW.correlation_group_id IS NOT NULL
          AND TRIM(NEW.correlation_group_id) != ''
          AND SUBSTR(NEW.correlation_group_id, 1, 7) != 'manual:'
        BEGIN
            SELECT RAISE(ABORT, 'Only manual correlation groups are allowed');
        END
        """
    )
    conn.execute(
        """
        CREATE TRIGGER IF NOT EXISTS trg_manual_group_update
        BEFORE UPDATE OF correlation_group_id ON alerts
        WHEN NEW.correlation_group_id IS NOT NULL
          AND TRIM(NEW.correlation_group_id) != ''
          AND SUBSTR(NEW.correlation_group_id, 1, 7) != 'manual:'
        BEGIN
            SELECT RAISE(ABORT, 'Only manual correlation groups are allowed');
        END
        """
    )


# Indexes the alerts no longer have, dropped from a database that has them:
# they were on community_id and correlation_group_id, which no stored alert
# has (the export works out each alert's Community ID itself). The live
# database's two took 9 MB, and every stored alert was written to them
# (17 Dec 2026).
DROPPED_INDEXES = ("idx_alerts_community_id", "idx_alerts_correlation_group_id")


def _create_indexes(conn: sqlite3.Connection) -> None:
    present = {
        name for (name,) in conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index' AND tbl_name = 'alerts'"
        )
    }
    for name in DROPPED_INDEXES:
        if name in present:
            conn.execute(f"DROP INDEX {name}")

    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_alerts_event_ts_utc
        ON alerts(event_ts_utc)
        """
    )

    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_alerts_engine_event_ts
        ON alerts(engine, event_ts_utc)
        """
    )

    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_alerts_rule_key
        ON alerts(rule_key)
        """
    )

    conn.execute(
        """
        CREATE INDEX IF NOT EXISTS idx_alerts_flow_id
        ON alerts(flow_id)
        """
    )

    conn.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS ux_alerts_event_hash
        ON alerts(event_hash)
        """
    )

    conn.execute(
        """
        CREATE UNIQUE INDEX IF NOT EXISTS ux_alerts_uid
        ON alerts(uid)
        """
    )


# The Alert Explorer's filters, each with the engine and time after it: a
# filter's alerts are counted, and come newest first, from its index alone,
# without reading the alerts (which are large) one by one. The expressions
# are the ones ids.dashboard_data's filters use.
FILTER_INDEXES = {
    "idx_alerts_severity": "MIN(4, MAX(1, COALESCE(severity, priority, 4))), engine, event_ts_utc",
    "idx_alerts_protocol": "lower(protocol), engine, event_ts_utc",
    "idx_alerts_class": "lower(classification), engine, event_ts_utc",
    "idx_alerts_service": "lower(service), engine, event_ts_utc",
    "idx_alerts_app": "lower(app), engine, event_ts_utc",
    "idx_alerts_sid": "sid, gid, rev, engine, event_ts_utc",
    # The addresses' also hold what the Devices page counts a device's
    # alerts by (the other address, the rule, the app), so it reads them
    # alone (ids/devices.py): an alert is about 2 KB, and a week of the
    # router's (71,687) took 17 s to read from disk (15 Dec 2026).
    "idx_alerts_src_addr": "src_addr, engine, event_ts_utc, dst_addr, gid, sid, rev, app",
    "idx_alerts_dst_addr": "dst_addr, engine, event_ts_utc, src_addr, gid, sid, rev, app",
    "idx_alerts_src_port": "src_port, engine, event_ts_utc",
    "idx_alerts_dst_port": "dst_port, engine, event_ts_utc",
}


def _fill_app(conn: sqlite3.Connection) -> None:
    """The app column of the alerts stored before it, once, when it is
    added: from the app_id Snort wrote in each alert (kept in raw_json)."""
    conn.execute(
        """
        UPDATE alerts
        SET app = NULLIF(TRIM(json_extract(raw_json, '$.app_id')), '')
        WHERE engine = 'snort'
            AND raw_json LIKE '%"app_id"%'
            AND json_valid(raw_json)
        """
    )


def _create_filter_indexes(conn: sqlite3.Connection) -> None:
    """Creates the filter indexes, and makes one again whose columns have
    changed (as the addresses' did on 15 Dec 2026): it reads every alert,
    once, when the collector starts."""
    made = {
        name: " ".join(sql.split())
        for name, sql in conn.execute(
            "SELECT name, sql FROM sqlite_master WHERE type = 'index' AND tbl_name = 'alerts' AND sql IS NOT NULL"
        )
    }
    for name, columns in FILTER_INDEXES.items():
        wanted = " ".join(f"CREATE INDEX {name} ON alerts({columns})".split())
        if made.get(name, wanted) != wanted:
            conn.execute(f"DROP INDEX {name}")
        conn.execute(f"CREATE INDEX IF NOT EXISTS {name} ON alerts({columns})")


def ensure_schema(conn: sqlite3.Connection, uid_mark: Path | None = None) -> None:
    """Creates or updates the tables and indexes, and gives the alerts
    stored before UIDs theirs (ids/uids.py, ``uid_mark`` its mark file)."""
    _create_tables(conn)
    # The TLS fingerprints each device has used (ids/tls_fingerprints.py).
    create_fingerprint_tables(conn)
    # Snort's record of each TLS connection, from its extractor (ids/snort_tls.py).
    create_snort_tls_tables(conn)
    # The Client Hellos read from Suricata's pcap files (ids/tls_check.py).
    create_tls_check_tables(conn)
    # The names the devices looked up in DNS (ids/dns_names.py).
    create_dns_tables(conn)
    # The names given to the lab's devices (ids/device_names.py).
    create_device_name_tables(conn)
    had_app = "app" in _table_columns(conn, "alerts")

    _add_missing_columns(
        conn,
        "alerts",
        ALERT_BASE_COLUMNS,
    )

    _add_missing_columns(
        conn,
        "alerts",
        ALERT_PHASE1_COLUMNS,
    )

    if not had_app:
        _fill_app(conn)

    _create_indexes(conn)
    _create_filter_indexes(conn)
    # UIDs for the alerts stored before them (after the indexes, which
    # assign_uids looks them up through).
    assign_uids(conn, uid_mark)
    _create_manual_correlation_guards(conn)

    conn.commit()
