from datetime import datetime

from ids.capture_stats import TAIL_BYTES, snort_last_hour, suricata_last_hour

# 10 November 2026, 12:00:00 local time, as both engines write it.
NOON = int(datetime(2026, 11, 10, 12, 0, 0).timestamp() * 1000)
# Suricata writes its statistics every 8 seconds.
NEXT_BLOCK_MS = 8_000


def test_snort_adds_up_its_minutes_of_the_last_hour(tmp_path):
    path = tmp_path / "perf_monitor_base.csv"
    second = NOON // 1000
    path.write_text(
        "#timestamp,ac_bnfa.searches,daq.received,daq.analyzed,daq.dropped\n"
        # Over an hour ago: left out.
        f"{second - 3_700},5,900,900,9\n"
        f"{second - 120},5,70,68,2\n"
        # Snort started again, with its columns in another order.
        "#timestamp,daq.dropped,daq.received\n"
        f"{second - 60},1,30\n"
        f"{second},0,25\n"
    )

    assert snort_last_hour(path, NOON) == {"packets": 125, "dropped": 3, "minutes": 3}


def test_snort_without_its_file_or_columns_says_nothing(tmp_path):
    other = tmp_path / "other.csv"
    other.write_text("#timestamp,ac_bnfa.searches\n1794293543,77\n")

    assert snort_last_hour(tmp_path / "missing.csv", NOON) is None
    assert snort_last_hour(other, NOON) is None


def _suricata_block(clock, uptime, packets, drops=None, other_counters=0):
    lines = [
        "-" * 84,
        f"Date: 11/10/2026 -- {clock} (uptime: {uptime})",
        "-" * 84,
        "Counter                                       | TM Name                   | Value",
        "-" * 84,
        f"capture.kernel_packets                        | Total                     | {packets}",
    ]
    # stats.log leaves out a counter that is 0.
    if drops is not None:
        lines.append(f"capture.kernel_drops                          | Total                     | {drops}")
    lines.append(f"decoder.pkts                                  | Total                     | {packets}")
    # The many others a block has (107 on the lab VM).
    lines += [
        f"app_layer.flow.counter_{number:04}                   | Total                     | {number}"
        for number in range(other_counters)
    ]
    return "\n".join(lines) + "\n"


def _half_written(clock, uptime, packets):
    """The block Suricata was writing as the file was read: it ends in its
    packet count, cut short."""
    block = _suricata_block(clock, uptime, packets)
    return block[: block.index(f"| {packets}") + 4]


def test_suricata_counts_the_last_hour_of_its_totals(tmp_path):
    path = tmp_path / "stats.log"
    path.write_text(
        _suricata_block("10:58:00", "0d, 02h 58m 00s", 5_000)
        + _suricata_block("11:01:00", "0d, 03h 01m 00s", 6_000, drops=4)
        + _suricata_block("12:00:00", "0d, 04h 00m 00s", 9_000, drops=10)
        # Read with 90 of its 9,050 packets written: left out.
        + _half_written("12:00:08", "0d, 04h 00m 08s", 9_050)
    )

    # From the 11:01 block, the oldest within the hour, to the 12:00 block.
    assert suricata_last_hour(path, NOON + NEXT_BLOCK_MS) == {"packets": 3_000, "dropped": 6, "minutes": 59}


def test_suricata_reads_back_as_far_as_its_hour_takes(tmp_path):
    path = tmp_path / "stats.log"
    # A block every 5 minutes from 10:50 to 12:00, each with 1,000 other
    # counters: an hour of them is more than a tail of TAIL_BYTES (Snort's
    # file is read from one) and more than one read of the file.
    clocks = [f"{10 + minute // 60}:{minute % 60:02}:00" for minute in range(50, 125, 5)]
    # Started at 05:50, so up 5 hours at the first block.
    uptimes = [f"0d, {(300 + 5 * index) // 60:02}h {(300 + 5 * index) % 60:02}m 00s" for index in range(len(clocks))]
    path.write_text(
        "".join(
            _suricata_block(clock, uptime, 1_000 * index, drops=2 * index, other_counters=1_000)
            for index, (clock, uptime) in enumerate(zip(clocks, uptimes))
        )
        + _half_written("12:00:08", "0d, 06h 10m 08s", 14_050)
    )
    assert clocks[2] == "11:00:00" and clocks[-1] == "12:00:00"
    assert path.stat().st_size > 2 * TAIL_BYTES

    # From the 11:00 block (the third) to the 12:00 block (the fifteenth).
    assert suricata_last_hour(path, NOON + NEXT_BLOCK_MS) == {"packets": 12_000, "dropped": 24, "minutes": 60}


def test_suricata_started_in_the_last_hour_counts_since_it_started(tmp_path):
    path = tmp_path / "stats.log"
    path.write_text(
        _suricata_block("11:10:00", "0d, 05h 00m 00s", 50_000, drops=40)
        # Started again at 11:30.
        + _suricata_block("11:31:00", "0d, 00h 01m 00s", 100)
        + _suricata_block("12:00:00", "0d, 00h 30m 00s", 1_200)
        + _half_written("12:00:08", "0d, 00h 30m 08s", 1_210)
    )

    assert suricata_last_hour(path, NOON + NEXT_BLOCK_MS) == {"packets": 1_200, "dropped": 0, "minutes": 30}
    assert suricata_last_hour(tmp_path / "missing.log", NOON) is None


def test_suricata_without_two_blocks_of_its_hour_says_nothing(tmp_path):
    path = tmp_path / "stats.log"
    # Just after the nightly rotation: one block of a run that started a day
    # before (its totals are of the whole day), and the one being written.
    path.write_text(
        _suricata_block("11:59:52", "1d, 03h 00m 00s", 1_300_000)
        + _half_written("12:00:00", "1d, 03h 00m 08s", 1_300_050)
    )
    assert suricata_last_hour(path, NOON) is None

    # Only the block being written.
    path.write_text(_half_written("12:00:00", "1d, 03h 00m 08s", 1_300_050))
    assert suricata_last_hour(path, NOON) is None
