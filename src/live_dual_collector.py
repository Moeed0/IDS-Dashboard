from __future__ import annotations

import json
import sqlite3
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from ids.alert_archive import archive_old_alerts
from ids.config import Settings, get_settings
from ids.db import (
    connect_database,
    insert_alert_batch,
    prune_alerts,
)
from ids.live_normalizer import normalize_live_event
from ids.schema import ensure_schema
from ids.snort_tls import connection as snort_connection
from ids.snort_tls import prune as prune_snort_tls
from ids.dns_names import answers as dns_answers, prune as prune_dns_answers, record_answers
from ids.snort_tls import record_connections
from ids.tls_check import PcapReader
from ids.tls_check import prune as prune_tls_hellos
from ids.tailer import PersistentJsonTailer
from ids.tls_fingerprints import handshake, quic_record, record_handshakes

# How often the journal gets a line of how many alerts were stored.
SUMMARY_SECONDS = 60
# The kept connection's log (the -wal file) is cut back to this after a
# checkpoint; without a limit it keeps the size of the biggest it has been,
# which a flood would leave at hundreds of MB.
WAL_LIMIT_BYTES = 64 * 1024 * 1024


class KeptConnection:
    """The collector's connection for its batches, kept open from one batch
    to the next. A connection of its own for each batch wrote every batch
    twice: closing the last connection to the database copies its log into
    it and deletes the log, and often no other was open (on 11 Dec 2026,
    flood-sized batches wrote 1.6 GB per 10,000 alerts that way, 0.85 GB
    with the connection kept, and stored 25% slower). Closed after a failed
    write, so the next batch opens one afresh."""

    def __init__(self, db_file: Path) -> None:
        self.db_file = db_file
        self._conn: sqlite3.Connection | None = None

    def get(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = connect_database(self.db_file)
            self._conn.execute(f"PRAGMA journal_size_limit = {WAL_LIMIT_BYTES}")
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            conn, self._conn = self._conn, None
            conn.close()


@dataclass
class PendingBatch:
    """
    Alerts waiting for a database flush plus the latest source position
    that has been fully processed in this batch.

    Source positions are acknowledged only after the database write
    succeeds. This keeps non-alert Suricata events from advancing the
    persisted position past an earlier uncommitted alert.
    """

    rows: list[dict] = field(default_factory=list)
    # Suricata's TLS and QUIC handshakes' fingerprints (ids/tls_fingerprints.py).
    handshakes: list[dict] = field(default_factory=list)
    # Who sent each of Suricata's QUIC records: a server's answers a hello.
    quic_records: list[dict] = field(default_factory=list)
    # Snort's extractor lines: its record of each TLS connection (ids/snort_tls.py).
    snort_tls: list[dict] = field(default_factory=list)
    # Suricata's DNS answers: the name each device looked up for an address (ids/dns_names.py).
    dns: list[dict] = field(default_factory=list)
    latest_positions: dict[str, tuple[int, int]] = field(
        default_factory=dict
    )
    processed_lines: int = 0

    def record_position(
        self,
        engine: str,
        inode: int,
        offset: int,
    ) -> None:
        self.latest_positions[engine] = (
            inode,
            offset,
        )
        self.processed_lines += 1


def log_files(settings: Settings) -> dict[str, Path]:
    """The alert log of each engine this machine runs (IDS_ENGINES)."""
    files = {
        "snort": settings.snort_alert_file,
        "suricata": settings.suricata_eve_file,
    }
    return {engine: files[engine] for engine in settings.engines}


# The source name of Snort's extractor log, beside the engines' alert logs.
SNORT_TLS = "snort_tls"


def sources(settings: Settings) -> dict[str, Path]:
    """Every log the collector reads: each engine's alerts, and Snort's
    record of each TLS connection when this machine runs Snort."""
    files = log_files(settings)
    if "snort" in files:
        files[SNORT_TLS] = settings.snort_tls_file
    return files


def build_tailers(
    settings: Settings,
    *,
    start_at_end: bool = True,
) -> dict[str, PersistentJsonTailer]:
    """One tailer per log, each saving its place in the state file."""
    return {
        engine: PersistentJsonTailer(
            path,
            settings.state_file,
            engine,
            start_at_end=start_at_end,
        )
        for engine, path in sources(settings).items()
    }


def uid_mark(settings: Settings) -> Path:
    """The last alert UID given (ids/uids.py), beside the collector's state,
    where a restored backup of the database can't take it back."""
    return settings.state_file.with_name("last_uid")


def setup_database(settings: Settings) -> None:
    conn = connect_database(settings.db_file)

    try:
        ensure_schema(conn, uid_mark(settings))
        conn.commit()
    finally:
        conn.close()


def flush_pending(
    settings: Settings,
    pending: PendingBatch,
    tailers: dict[str, PersistentJsonTailer],
    kept: KeptConnection | None = None,
) -> Counter[str]:
    """Writes the batch's alerts and acknowledges its log positions; how
    many alerts of each engine it wrote. On the ``kept`` connection when
    given, else on one of its own."""
    written: Counter[str] = Counter()

    if not pending.latest_positions:
        return written

    # First write alerts. If this fails, no source position is acknowledged.
    if pending.rows or pending.handshakes or pending.quic_records or pending.snort_tls or pending.dns:
        conn = kept.get() if kept is not None else connect_database(settings.db_file)

        try:
            if pending.handshakes or pending.quic_records:
                record_handshakes(conn, pending.handshakes, pending.quic_records)

            if pending.snort_tls:
                record_connections(conn, pending.snort_tls)

            if pending.dns:
                record_answers(conn, pending.dns)

            insert_alert_batch(
                conn,
                pending.rows,
                uid_mark(settings),
            )


            conn.commit()

        except BaseException:
            # Closing undoes what was written before the alerts (their
            # insert commits on its own).
            if kept is not None:
                kept.close()
            raise

        finally:
            if kept is None:
                conn.close()

    # Acknowledge only after the successful database write.
    for engine, (inode, offset) in (
        pending.latest_positions.items()
    ):
        tailers[engine].acknowledge(
            inode,
            offset,
        )

    written.update(row.get("engine") for row in pending.rows)
    pending.rows.clear()
    pending.handshakes.clear()
    pending.quic_records.clear()
    pending.snort_tls.clear()
    pending.dns.clear()
    pending.latest_positions.clear()
    pending.processed_lines = 0
    return written


def stored_summary(stored: Counter[str], settings: Settings) -> str:
    """One journal line for the alerts stored in the last minute, in place
    of a line for each alert."""
    per_engine = ", ".join(
        f"{engine} {stored[engine]}" for engine in settings.engines
    )
    return (
        f"[STORED] {sum(stored.values())} alerts in the last minute: "
        f"{per_engine}"
    )


def archive_summary(settings: Settings) -> str:
    """Where the alerts past the database's limit go, for the startup lines."""
    if not settings.alert_archive_days:
        return (
            f"off: alerts past the newest {settings.alert_retention} "
            "are deleted"
        )

    return (
        f"{settings.alert_archive_dir}, alerts past the newest "
        f"{settings.alert_retention} for {settings.alert_archive_days} "
        f"days in {settings.alert_archive_zip_days}-day zips"
    )


def run_periodic_retention(
    settings: Settings,
    last_retention: float,
) -> float:
    now = time.monotonic()

    if (
        now - last_retention
        < settings.retention_interval_seconds
    ):
        return last_retention

    conn = connect_database(settings.db_file)

    try:
        if settings.alert_archive_days:
            run = archive_old_alerts(
                conn,
                settings.alert_retention,
                settings.alert_archive_dir,
                days=settings.alert_archive_days,
                zip_days=settings.alert_archive_zip_days,
            )

            for path in run.packed:
                print(f"[ARCHIVE] packed {path}")

            for path in run.removed:
                print(
                    f"[ARCHIVE] removed {path}, past "
                    f"{settings.alert_archive_days} days"
                )

        else:
            prune_alerts(
                conn,
                settings.alert_retention,
            )

        # Snort's TLS connections and the Client Hellos from before the
        # oldest alert's.
        prune_snort_tls(conn)
        prune_dns_answers(conn)
        prune_tls_hellos(conn)
        conn.commit()

    # A full disk, say: the alerts stay in the database, past its limit,
    # until a later run can archive them.
    except OSError as error:
        print(
            f"[!] alert archive: {error}; the alerts over "
            f"{settings.alert_retention} stay in the database for now"
        )

    finally:
        conn.close()

    return time.monotonic()


def handle_line(
    engine: str,
    line: str,
    inode: int,
    offset: int,
    pending: PendingBatch,
) -> None:
    # Every successfully handled line advances the in-memory batch position.
    # Persistence happens only after flush_pending succeeds.
    if not line.strip():
        pending.record_position(
            engine,
            inode,
            offset,
        )
        return

    try:
        event = json.loads(line)
    except json.JSONDecodeError:
        print(
            f"[!] {engine}: invalid JSON at offset {offset}; "
            "skipping line."
        )

        pending.record_position(
            engine,
            inode,
            offset,
        )
        return

    if not isinstance(event, dict):
        print(
            f"[!] {engine}: JSON value is not an object; "
            "skipping line."
        )

        pending.record_position(
            engine,
            inode,
            offset,
        )
        return

    # Snort's extractor log has no alerts: its TLS connections are stored,
    # its records of every connection skipped (ids/snort_tls.py).
    if engine == SNORT_TLS:
        found = snort_connection(event)
        if found is not None:
            pending.snort_tls.append(found)
        pending.record_position(
            engine,
            inode,
            offset,
        )
        return

    normalized = normalize_live_event(
        engine,
        event,
    )

    # Suricata has many EVE event types. Only alert events are inserted;
    # its TLS and QUIC records give the devices' fingerprints, and its DNS
    # answers the names the devices looked up.
    if normalized is None:
        if engine == "suricata":
            shake = handshake(event)
            if shake is not None:
                pending.handshakes.append(shake)
            quic = quic_record(event)
            if quic is not None:
                pending.quic_records.append(quic)
            pending.dns.extend(dns_answers(event))
        pending.record_position(
            engine,
            inode,
            offset,
        )
        return

    pending.rows.append(normalized)

    pending.record_position(
        engine,
        inode,
        offset,
    )


# How often Suricata's pcap files are read on for Client Hellos.
PCAP_SECONDS = 5.0


def poll_pcaps(
    settings: Settings, pcaps: PcapReader, unread: set[str], hellos_read: int,
) -> tuple[float, int]:
    """Reads on in Suricata's pcap files and stores their Client Hellos
    (ids/tls_check.py); when it ran, and how many it has read since the
    last summary."""
    conn = connect_database(settings.db_file)
    try:
        hellos_read += pcaps.poll(conn)
        unread.discard("suricata_pcap")
    # An unreadable file, or the database busy: tried again next time.
    except (OSError, sqlite3.Error) as error:
        if "suricata_pcap" not in unread:
            print(f"[!] suricata pcap: {error}")
        unread.add("suricata_pcap")
    finally:
        conn.close()
    return time.monotonic(), hellos_read


def run_collector(
    settings: Settings,
    *,
    start_at_end: bool = True,
) -> None:
    tailers = build_tailers(
        settings,
        start_at_end=start_at_end,
    )

    pending = PendingBatch()
    kept = KeptConnection(settings.db_file)
    stored: Counter[str] = Counter()
    # The logs said to be missing or unreadable, said once until they're back.
    unread: set[str] = set()

    last_flush = time.monotonic()
    last_retention = time.monotonic()
    last_summary = time.monotonic()
    # Suricata's pcap files, read every few seconds for the Client Hellos.
    pcaps = PcapReader(settings.suricata_pcap) if "suricata" in settings.engines else None
    last_pcap = 0.0
    hellos_read = 0

    print("=== Dual IDS Collector ===")
    print(
        f"Database:        {settings.db_file}"
    )
    for engine, path in sources(settings).items():
        print(
            f"{engine.capitalize() + ':':<18}{path}"
        )
    if pcaps is not None:
        print(
            f"Suricata pcap:    {settings.suricata_pcap}.*"
        )
    print(
        f"State:            {settings.state_file}"
    )
    print(
        f"Archive:          {archive_summary(settings)}"
    )
    print(
        f"Start at end:     {start_at_end}"
    )
    print(
        f"Batch size:       {settings.batch_size} | "
        f"Flush: {settings.batch_flush_ms} ms"
    )

    while True:
        try:
            for engine, tailer in tailers.items():

                def callback(
                    line: str,
                    inode: int,
                    offset: int,
                ) -> None:
                    handle_line(
                        engine,
                        line,
                        inode,
                        offset,
                        pending,
                    )

                try:
                    tailer.poll(callback)
                    unread.discard(engine)

                except FileNotFoundError:
                    if engine not in unread:
                        print(
                            f"[!] {engine}: log file not found: "
                            f"{tailer.path}"
                        )
                    unread.add(engine)

                except PermissionError:
                    if engine not in unread:
                        print(
                            f"[!] {engine}: log file not readable: "
                            f"{tailer.path}"
                        )
                    unread.add(engine)

            now = time.monotonic()

            flush_due = (
                pending.rows
                and (
                    len(pending.rows)
                    >= settings.batch_size
                    or (
                        (
                            now - last_flush
                        ) * 1000
                        >= settings.batch_flush_ms
                    )
                )
            )

            # If there are only non-alert lines, we still need to persist
            # their source position eventually.
            position_flush_due = (
                pending.latest_positions
                and (
                    now - last_flush
                ) * 1000 >= settings.batch_flush_ms
            )

            if flush_due or position_flush_due:
                stored.update(
                    flush_pending(
                        settings,
                        pending,
                        tailers,
                        kept,
                    )
                )
                last_flush = time.monotonic()

            last_retention = run_periodic_retention(
                settings,
                last_retention,
            )

            if pcaps is not None and now - last_pcap >= PCAP_SECONDS:
                last_pcap, hellos_read = poll_pcaps(settings, pcaps, unread, hellos_read)

            if time.monotonic() - last_summary >= SUMMARY_SECONDS:
                print(stored_summary(stored, settings))
                stored.clear()
                if pcaps is not None:
                    print(f"[HELLOS] {hellos_read} TLS Client Hellos read from Suricata's pcap files in the last minute")
                    hellos_read = 0
                last_summary = time.monotonic()

            time.sleep(0.05)

        except KeyboardInterrupt:
            if pending.latest_positions:
                flush_pending(
                    settings,
                    pending,
                    tailers,
                    kept,
                )
            kept.close()

            print(
                "\nDual collector stopped."
            )
            return


def main() -> None:
    settings = get_settings()

    # Print the resolved paths BEFORE database setup/migration so an
    # incorrect environment variable is immediately visible.
    print("=== Dual IDS Collector Startup ===")
    print(f"Database:        {settings.db_file}")
    print(f"State:            {settings.state_file}")
    for engine, path in sources(settings).items():
        print(f"{engine.capitalize() + ':':<18}{path}")
    print()

    setup_database(settings)

    run_collector(
        settings,
        start_at_end=True,
    )


if __name__ == "__main__":
    main()
