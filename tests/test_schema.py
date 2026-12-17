"""Tests for IDS SQLite schema initialization."""

import sqlite3

from ids.schema import ensure_schema


def test_ensure_schema_drops_the_indexes_on_columns_no_alert_fills():
    conn = sqlite3.connect(":memory:")
    try:
        ensure_schema(conn)

        def indexes():
            return {row[1] for row in conn.execute("PRAGMA index_list('alerts')")}

        assert "idx_alerts_rule_key" in indexes()
        assert not indexes() & {"idx_alerts_community_id", "idx_alerts_correlation_group_id"}

        # A database from before has them: they go, and the columns stay.
        conn.execute("CREATE INDEX idx_alerts_community_id ON alerts(community_id)")
        conn.execute(
            "CREATE INDEX idx_alerts_correlation_group_id "
            "ON alerts(correlation_group_id, community_id, engine, event_ts_utc)"
        )
        ensure_schema(conn)
        assert not indexes() & {"idx_alerts_community_id", "idx_alerts_correlation_group_id"}
        columns = {row[1] for row in conn.execute("PRAGMA table_info('alerts')")}
        assert {"community_id", "correlation_group_id"} <= columns

        # Schema initialization should be safe to call repeatedly, and then
        # drops nothing.
        statements = []
        conn.set_trace_callback(statements.append)
        ensure_schema(conn)
        assert "idx_alerts_rule_key" in indexes()
        assert not [statement for statement in statements if statement.startswith("DROP INDEX")]
    finally:
        conn.close()


def test_ensure_schema_fills_the_app_of_older_snort_alerts_once():
    conn = sqlite3.connect(":memory:")
    try:
        # A database from before the app column: Snort's app_id is only in
        # each alert's raw JSON.
        conn.execute(
            "CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "engine TEXT, raw_json TEXT)"
        )
        conn.executemany(
            "INSERT INTO alerts (engine, raw_json) VALUES (?, ?)",
            [
                ("snort", '{"app_id": "IGMP", "msg": "x"}'),
                ("snort", '{"app_id": "", "msg": "x"}'),
                ("snort", '{"msg": "from before OpenAppID"}'),
                ("suricata", '{"app_id": "not Snort", "app_proto": "dns"}'),
            ],
        )

        ensure_schema(conn)

        assert [
            row[0] for row in conn.execute("SELECT app FROM alerts ORDER BY id")
        ] == ["IGMP", None, None, None]
        indexes = {row[1] for row in conn.execute("PRAGMA index_list('alerts')")}
        assert "idx_alerts_app" in indexes

        # Only when the column is new: a later start leaves the column as
        # the collector wrote it.
        conn.execute("UPDATE alerts SET app = 'kept' WHERE id = 1")
        ensure_schema(conn)
        assert conn.execute("SELECT app FROM alerts WHERE id = 1").fetchone()[0] == "kept"
    finally:
        conn.close()


def test_ensure_schema_makes_an_index_again_when_its_columns_change():
    conn = sqlite3.connect(":memory:")
    try:
        ensure_schema(conn)
        # The address indexes as they were before 15 Dec 2026.
        for side in ("src", "dst"):
            conn.execute(f"DROP INDEX idx_alerts_{side}_addr")
            conn.execute(f"CREATE INDEX idx_alerts_{side}_addr ON alerts({side}_addr, engine, event_ts_utc)")

        statements = []
        conn.set_trace_callback(statements.append)
        ensure_schema(conn)

        def columns(name):
            return [row[2] for row in conn.execute(f"PRAGMA index_info('{name}')")]

        # With what the Devices page counts by after the address, engine and time.
        assert columns("idx_alerts_src_addr") == [
            "src_addr", "engine", "event_ts_utc", "dst_addr", "gid", "sid", "rev", "app",
        ]
        assert columns("idx_alerts_dst_addr") == [
            "dst_addr", "engine", "event_ts_utc", "src_addr", "gid", "sid", "rev", "app",
        ]
        # Only those two made again.
        assert sorted(statement for statement in statements if statement.startswith("DROP INDEX")) == [
            "DROP INDEX idx_alerts_dst_addr",
            "DROP INDEX idx_alerts_src_addr",
        ]

        # A later start makes none again.
        statements.clear()
        ensure_schema(conn)
        assert not [statement for statement in statements if statement.startswith("DROP INDEX")]
    finally:
        conn.close()
