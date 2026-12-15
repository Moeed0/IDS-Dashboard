"""
How many packets each engine received and dropped over the last hour, from
the statistics the engines write: Snort's perf_monitor CSV (counts for each
minute) and Suricata's stats.log (totals since it started, every 8
seconds). A dropped packet is one the engine never looked at, so the alerts
it would have raised are missing.
"""

from __future__ import annotations

import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any

HOUR_MS = 60 * 60 * 1000
# More than an hour of Snort's file: a row is about 2 KB. Suricata's is read
# back as far as its hour takes (_suricata_lines_since): its blocks, about
# 10.7 KB every 8 s, put only its last 6 minutes in this many bytes, which
# the panel showed as its last hour until 15 Dec 2026.
TAIL_BYTES = 512 * 1024

_SURICATA_DATE = re.compile(
    r"^Date: (\d+/\d+/\d+ -- \d+:\d+:\d+) \(uptime: (\d+)d, (\d+)h (\d+)m (\d+)s\)"
)


def _tail_lines(path: Path) -> list[str]:
    """The file's last lines, without one cut at the start."""
    with open(path, "rb") as file:
        size = file.seek(0, os.SEEK_END)
        file.seek(max(0, size - TAIL_BYTES))
        lines = file.read().decode("utf-8", "replace").splitlines()
    return lines[1:] if size > TAIL_BYTES else lines


def snort_last_hour(path: Path | str, now_ms: int) -> dict[str, Any] | None:
    """Snort's packets and drops over its rows of the last hour; None when
    the file is missing or has no such columns."""
    try:
        with open(path, encoding="utf-8", errors="replace") as file:
            header = file.readline()
        lines = _tail_lines(Path(path))
    except OSError:
        return None

    packets = dropped = minutes = 0
    columns: dict[str, int] = {}
    counted = False

    for line in [header, *lines]:
        fields = line.strip().split(",")

        # Snort writes the column names again when it starts.
        if line.startswith("#"):
            columns = {name.lstrip("#"): index for index, name in enumerate(fields)}
            counted = counted or {"daq.received", "daq.dropped"} <= columns.keys()
            continue

        if "daq.received" not in columns or "daq.dropped" not in columns:
            continue

        try:
            at_ms = int(fields[columns["timestamp"]]) * 1000
            received = int(fields[columns["daq.received"]])
            lost = int(fields[columns["daq.dropped"]])
        except (KeyError, IndexError, ValueError):
            continue

        if at_ms > now_ms - HOUR_MS:
            packets += received
            dropped += lost
            minutes += 1

    if not counted:
        return None

    return {"packets": packets, "dropped": dropped, "minutes": minutes}


def _suricata_block_ms(found: re.Match[str]) -> int:
    return int(datetime.strptime(found[1], "%m/%d/%Y -- %H:%M:%S").timestamp() * 1000)


def _suricata_lines_since(path: Path, cutoff_ms: int, chunk: int = 1 << 20) -> list[str]:
    """The end of stats.log, read backwards until it reaches a block written
    before cutoff_ms (or the start of the file). Its blocks are too large for
    a fixed tail to hold an hour of them."""
    with open(path, "rb") as file:
        position = file.seek(0, os.SEEK_END)
        data = b""

        while position > 0:
            step = min(chunk, position)
            position -= step
            file.seek(position)
            data = file.read(step) + data

            lines = data.decode("utf-8", "replace").splitlines()
            if position > 0:
                lines = lines[1:]

            first = next(filter(None, map(_SURICATA_DATE.match, lines)), None)
            if first and _suricata_block_ms(first) < cutoff_ms:
                return lines

    return data.decode("utf-8", "replace").splitlines()


def suricata_last_hour(path: Path | str, now_ms: int) -> dict[str, Any] | None:
    """Suricata's packets and drops over the last hour (since it started,
    when that is later); None when the file is missing, has no complete
    block, or holds only one block of the hour from a run that started
    before it (as just after the nightly rotation). The newest block is left
    out: Suricata writes a block in pieces, and a file read in between holds
    part of it, its packet count cut short or missing (in a replay of 15 Dec
    2026, a count of -1.2 million). stats.log leaves out counters that are
    0, so a missing drop count is 0."""
    try:
        lines = _suricata_lines_since(Path(path), now_ms - HOUR_MS)
    except OSError:
        return None

    blocks: list[dict[str, int]] = []

    for line in lines:
        found = _SURICATA_DATE.match(line)

        if found:
            days, hours, minutes, seconds = (int(part) for part in found.groups()[1:])
            blocks.append({
                "at_ms": _suricata_block_ms(found),
                "uptime_ms": ((days * 24 + hours) * 60 + minutes) * 60_000 + seconds * 1000,
                "packets": 0,
                "dropped": 0,
            })
            continue

        name, _, rest = line.partition("|")
        key = {"capture.kernel_packets": "packets", "capture.kernel_drops": "dropped"}.get(name.strip())

        if blocks and key and rest.partition("|")[0].strip() == "Total":
            try:
                blocks[-1][key] = int(rest.rpartition("|")[2])
            except ValueError:
                pass

    # The newest block counts once the next has begun.
    blocks = blocks[:-1]

    if not blocks:
        return None

    latest = blocks[-1]
    started_ms = latest["at_ms"] - latest["uptime_ms"]
    # The oldest block of this run in the last hour (its start, worked out
    # from whole seconds, within 2 s of the latest's).
    since = next(
        (
            block for block in blocks
            if block["at_ms"] >= latest["at_ms"] - HOUR_MS
            and abs(block["at_ms"] - block["uptime_ms"] - started_ms) <= 2000
            and block is not latest
        ),
        None,
    )

    # Started in the last hour: its totals are since it started.
    if latest["uptime_ms"] <= HOUR_MS:
        return {
            "packets": latest["packets"],
            "dropped": latest["dropped"],
            "minutes": latest["uptime_ms"] // 60_000,
        }

    # One block of the hour, from a run that started before it: its totals
    # are since it started, far more than an hour's, and nothing is there
    # to take from them.
    if since is None:
        return None

    return {
        "packets": latest["packets"] - since["packets"],
        "dropped": latest["dropped"] - since["dropped"],
        "minutes": (latest["at_ms"] - since["at_ms"]) // 60_000,
    }
