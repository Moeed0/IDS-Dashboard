import json
import os
import re
import sqlite3
import time
from datetime import datetime, timedelta

import pytest

from ids.combined_detections import PKT
from ids.uids import assign_uids
from ids.alert_archive import TooManyAlerts
from ids.dashboard_data import (
    AlertFilter,
    alert_detail,
    alerts,
    combined_export,
    export_window,
    filter_values,
    live,
    overview,
    parse_address,
    parse_network,
    parse_rule,
    rule_pairs,
    selection,
    selection_export,
    status,
)


def _ms(*parts):
    return int(datetime(*parts, tzinfo=PKT).timestamp() * 1000)


def _database(path, alerts):
    connection = sqlite3.connect(path)
    connection.execute(
        "CREATE TABLE alerts (id INTEGER PRIMARY KEY, engine TEXT, "
        "event_ts_utc INTEGER, gid INTEGER, sid INTEGER, rev INTEGER, msg TEXT, "
        "classification TEXT, severity INTEGER, priority INTEGER, protocol TEXT, "
        "service TEXT, src_addr TEXT, src_port INTEGER, dst_addr TEXT, "
        "dst_port INTEGER, rule_key TEXT, raw_json TEXT, uid INTEGER, app TEXT)"
    )
    connection.executemany(
        "INSERT INTO alerts (engine, event_ts_utc, gid, sid, rev, msg, classification, "
        "severity, protocol, service, src_addr, src_port, dst_addr, dst_port, raw_json, app) "
        "VALUES (:engine, :time, :gid, :sid, :rev, :msg, :class, :severity, :protocol, "
        ":service, :src_addr, :src_port, :dst_addr, :dst_port, :raw_json, :app)",
        [
            {
                "rev": 1, "class": None, "severity": 3, "protocol": None, "service": None,
                "src_addr": None, "src_port": None, "dst_addr": None, "dst_port": None,
                "raw_json": "{}", "app": None,
                **alert,
            }
            for alert in alerts
        ],
    )
    # Each alert's UID, as the collector gives it.
    assign_uids(connection)
    connection.commit()
    connection.close()


def _alert(engine, time, gid, sid, msg, **fields):
    return {"engine": engine, "time": time, "gid": gid, "sid": sid, "msg": msg, **fields}


IPV4_OPTION = (116, 444, "(ipv4) IPv4 option set")
PADDING = (1, 2200007, "SURICATA IPv4 padding required ")


def _sources(tmp_path):
    """Snort and Suricata configured with EXTERNAL_NET outside HOME_NET."""
    snort = tmp_path / "snort.lua"
    snort.write_text("HOME_NET = '192.168.50.0/24'\nEXTERNAL_NET = '!$HOME_NET'\n")
    suricata = tmp_path / "suricata.yaml"
    suricata.write_text('    HOME_NET: "[192.168.50.0/24]"\n    EXTERNAL_NET: "any"\n')
    return {
        "snort": {"config_file": str(snort), "engine_rule_count": 48661},
        "suricata": {"config_file": str(suricata), "engine_rule_count": 68823},
    }


def test_overview_counts_end_where_both_engines_are_complete(tmp_path):
    db_path = tmp_path / "ids_live.db"
    _database(
        db_path,
        [
            _alert("snort", _ms(2026, 11, 2, 13, 0), 1, 51037, "POLICY-OTHER IGMP membership query attempt"),
            _alert("snort", _ms(2026, 11, 3, 13, 30), 1, 24301, "PROTOCOL-ICMP IPv6 MLD multicast listener query attempt"),
            _alert("snort", _ms(2026, 11, 3, 14, 0), *IPV4_OPTION),
            _alert("snort", _ms(2026, 11, 3, 14, 10), *IPV4_OPTION),
            # Snort's newest stored alert; Suricata's alerts after it wait
            # for Snort's next batch.
            _alert("snort", _ms(2026, 11, 3, 14, 20, 30, 500000), *IPV4_OPTION),
            _alert("suricata", _ms(2026, 11, 3, 13, 0), *PADDING),
            _alert("suricata", _ms(2026, 11, 3, 14, 5), *PADDING),
            _alert("suricata", _ms(2026, 11, 3, 14, 22, 10), 1, 2001119, "ET DNS Standard query response, Refused"),
        ],
    )

    data = overview(db_path, _sources(tmp_path), alert_retention=50000)

    end = _ms(2026, 11, 3, 14, 20, 30)
    assert data["complete_end_ms"] == end
    assert data["alert_retention"] == 50000
    # Every stored alert counts here. The lab attacker (config/lab_phases.json)
    # is inside HOME_NET, which Snort's EXTERNAL_NET leaves out.
    assert data["engines"] == {
        "snort": {
            "newest_ms": _ms(2026, 11, 3, 14, 20, 30, 500000),
            "alerts": 5,
            "oldest_ms": _ms(2026, 11, 2, 13, 0),
            "rules": 48661,
            "home_net": "192.168.50.0/24",
            "external_net": "!$HOME_NET",
            "unmatched_lab_attackers": ["192.168.50.141"],
        },
        "suricata": {
            "newest_ms": _ms(2026, 11, 3, 14, 22, 10),
            "alerts": 3,
            "oldest_ms": _ms(2026, 11, 3, 13, 0),
            "rules": 68823,
            "home_net": "[192.168.50.0/24]",
            "external_net": "any",
            "unmatched_lab_attackers": [],
        },
    }
    # The last hour ends where both engines are complete. Alerts without
    # addresses are never on one packet.
    assert data["last_hour"] == {
        "start_ms": end - 3_600_000,
        "end_ms": end,
        "off": [],
        "alerts": {"snort": 3, "suricata": 1},
        "packets": 4,
        "both": 0,
        "snort_only": 3,
        "suricata_only": 1,
    }

    day = data["last_day"]
    # Whole 15-minute steps before the complete time.
    assert (day["start_ms"], day["end_ms"], day["step_ms"]) == (
        _ms(2026, 11, 2, 14, 15), _ms(2026, 11, 3, 14, 15), 900_000,
    )
    assert [len(day["alerts"][engine]) for engine in ("snort", "suricata")] == [96, 96]

    def busy(engine):
        start = datetime.fromtimestamp(day["start_ms"] / 1000, tz=PKT)
        return {
            f"{start + timedelta(minutes=15 * index):%H:%M}": count
            for index, count in enumerate(day["alerts"][engine])
            if count
        }

    assert busy("snort") == {"13:30": 1, "14:00": 2}
    assert busy("suricata") == {"13:00": 1, "14:00": 1}
    # The top rules cover the last day up to the complete time. A GID other
    # than 1 is kept in the rule's name too.
    assert data["top_rules"] == {
        "length": "1 day",
        "start_ms": end - 86_400_000,
        "end_ms": end,
        "rules": {
            "snort": [
                {
                    "rule": "116:444", "gid": 116, "sid": 444, "rev": 1,
                    "message": "(ipv4) IPv4 option set", "alerts": 2,
                },
                {
                    "rule": "24301", "gid": 1, "sid": 24301, "rev": 1,
                    "message": "PROTOCOL-ICMP IPv6 MLD multicast listener query attempt",
                    "alerts": 1,
                },
            ],
            "suricata": [
                {
                    "rule": "2200007", "gid": 1, "sid": 2200007, "rev": 1,
                    "message": "SURICATA IPv4 padding required", "alerts": 2,
                },
            ],
        },
    }
    # The screen's data is plain JSON.
    assert json.loads(json.dumps(data)) == data


def test_top_rules_list_each_revision_of_a_rule(tmp_path):
    db_path = tmp_path / "ids_live.db"
    mld = (1, 24301, "PROTOCOL-ICMP IPv6 MLD multicast listener query attempt")
    _database(
        db_path,
        [
            # The rule before and after a rule update.
            _alert("snort", _ms(2026, 11, 3, 13, 0), *mld, rev=4),
            _alert("snort", _ms(2026, 11, 3, 13, 30), *mld, rev=5),
            _alert("snort", _ms(2026, 11, 3, 13, 40), *mld, rev=5),
            _alert("snort", _ms(2026, 11, 3, 14, 20), *IPV4_OPTION),
            _alert("suricata", _ms(2026, 11, 3, 14, 30), *PADDING),
        ],
    )

    top = overview(db_path, {})["top_rules"]["rules"]["snort"]

    assert [(row["rule"], row["rev"], row["alerts"]) for row in top] == [
        ("24301", 5, 2), ("24301", 4, 1),
    ]


def test_chart_step_and_top_rules_window_can_be_chosen(tmp_path):
    db_path = tmp_path / "ids_live.db"
    mld = (1, 24301, "PROTOCOL-ICMP IPv6 MLD multicast listener query attempt")
    _database(
        db_path,
        [
            _alert("snort", _ms(2026, 11, 3, 13, 0), *mld, rev=4),
            _alert("snort", _ms(2026, 11, 3, 13, 30), *mld, rev=5),
            _alert("snort", _ms(2026, 11, 3, 13, 40), *mld, rev=5),
            _alert("snort", _ms(2026, 11, 3, 14, 20), *IPV4_OPTION),
            _alert("suricata", _ms(2026, 11, 3, 14, 30), *PADDING),
        ],
    )

    data = overview(db_path, {}, step_minutes=5, top_rules_length="1 hour")

    # Complete up to 14:19:59, the last whole second before Snort's newest.
    day = data["last_day"]
    assert (day["end_ms"], day["step_ms"], len(day["alerts"]["snort"])) == (
        _ms(2026, 11, 3, 14, 15), 300_000, 288,
    )
    assert sum(day["alerts"]["snort"]) == 3
    top = data["top_rules"]
    assert (top["length"], top["start_ms"], top["end_ms"]) == (
        "1 hour", _ms(2026, 11, 3, 13, 19, 59), _ms(2026, 11, 3, 14, 19, 59),
    )
    assert [(row["rule"], row["rev"], row["alerts"]) for row in top["rules"]["snort"]] == [
        ("24301", 5, 2),
    ]
    assert top["rules"]["suricata"] == []
    with pytest.raises(ValueError):
        overview(db_path, {}, step_minutes=7)
    with pytest.raises(ValueError):
        overview(db_path, {}, top_rules_length="2 hours")


def test_overview_of_an_empty_database(tmp_path):
    db_path = tmp_path / "ids_live.db"
    _database(db_path, [])

    data = overview(db_path, {})

    assert data["complete_end_ms"] is None
    assert data["last_hour"] is None
    assert data["last_day"] is None
    assert data["top_rules"] is None
    assert data["engines"]["snort"]["newest_ms"] is None
    assert data["engines"]["snort"]["alerts"] == 0


def _alert_list_database(tmp_path):
    db_path = tmp_path / "ids_live.db"
    _database(
        db_path,
        [
            _alert(
                "suricata", _ms(2026, 11, 3, 12, 38, 48), 1, 2001119,
                "ET DNS Standard query response, Refused",
                **{"class": "Not Suspicious Traffic", "protocol": "UDP", "service": "dns",
                   "src_addr": "192.168.50.1", "src_port": 53,
                   "dst_addr": "192.168.50.122", "dst_port": 50160},
            ),
            _alert(
                "snort", _ms(2026, 11, 3, 12, 39, 49), *IPV4_OPTION,
                **{"class": "none", "protocol": "IP", "service": "unknown", "app": "IGMP",
                   "src_addr": "192.168.50.122", "dst_addr": "224.0.0.2"},
            ),
            _alert(
                "suricata", _ms(2026, 11, 3, 12, 40, 8), 1, 2030387,
                "ET EXPLOIT Possible CVE-2020-11899 Multicast out-of-bound read",
                **{"severity": 1, "protocol": "UDP",
                   "src_addr": "fe80:0000:0000:0000:2d37:6cf4:f5c8:64f7", "src_port": 5353,
                   "dst_addr": "ff02:0000:0000:0000:0000:0000:0000:00fb", "dst_port": 5353},
            ),
        ],
    )
    return db_path


def test_alert_list_pages_newest_first(tmp_path):
    db_path = _alert_list_database(tmp_path)

    first = alerts(db_path, page_size=2)
    second = alerts(db_path, page=2, page_size=2)

    assert (first["total"], first["page"], first["pages"]) == (3, 1, 2)
    assert [row["rule"] for row in first["rows"]] == ["2030387", "116:444"]
    assert [row["rule"] for row in second["rows"]] == ["2001119"]
    # A page past the last is the last page.
    assert alerts(db_path, page=9, page_size=2)["page"] == 2
    newest, snort = first["rows"]
    assert newest == {
        "id": 3,
        "engine": "suricata",
        "time_ms": _ms(2026, 11, 3, 12, 40, 8),
        "rule": "2030387",
        "gid": 1,
        "sid": 2030387,
        "rev": 1,
        "message": "ET EXPLOIT Possible CVE-2020-11899 Multicast out-of-bound read",
        "class": None,
        "severity": 1,
        "protocol": "UDP",
        "service": None,
        # Suricata names no app.
        "app": None,
        # IPv6 in its short form, with brackets before the port.
        "src": "[fe80::2d37:6cf4:f5c8:64f7]:5353",
        "dst": "[ff02::fb]:5353",
        # Its UID: minute 3,340 (3 Nov, 07:40 UTC) times 16,384, the
        # minute's first alert. Its packet is named by its first alert's:
        # this one.
        "uid": "01M6000",
        "packet": "01M6000",
        "both": False,
        # Traffic in the lab, named for the App / Traffic column
        # (ids/device_names.py): to ff02::fb on 5353, mDNS.
        "lan": "mDNS",
    }
    # "none" and "unknown" say nothing; an address without a port is alone.
    assert (snort["class"], snort["service"], snort["src"]) == (None, None, "192.168.50.122")
    # The application OpenAppID named for Snort's alert.
    assert snort["app"] == "IGMP"


def test_alert_list_filters_and_searches_by_app(tmp_path):
    db_path = _alert_list_database(tmp_path)

    def rules(**chosen):
        return [row["rule"] for row in alerts(db_path, filters=AlertFilter(**chosen))["rows"]]

    # In any case; only Snort's alerts have an app.
    assert rules(app="igmp") == ["116:444"]
    assert rules(app="HTTP") == []
    assert rules(search="igmp") == ["116:444"]


def test_alert_list_filters_by_engine_time_and_search(tmp_path):
    db_path = _alert_list_database(tmp_path)

    def rules(**query):
        return [row["rule"] for row in alerts(db_path, **query)["rows"]]

    assert rules(engine="snort") == ["116:444"]
    assert rules(since_ms=_ms(2026, 11, 3, 12, 39)) == ["2030387", "116:444"]
    # The search looks at the message, rule, class, endpoints and PKT time,
    # in any case.
    assert rules(search="refused") == ["2001119"]
    assert rules(search="116:444") == ["116:444"]
    # The rule as the screens show it, gid:sid:rev.
    assert rules(search="1:2001119:1") == ["2001119"]
    assert rules(search="not suspicious") == ["2001119"]
    assert rules(search="192.168.50.1:53") == ["2001119"]
    assert rules(search="12:40:08") == ["2030387"]
    assert rules(search="100%") == []
    assert alerts(db_path, search="nothing like this")["pages"] == 1


def test_alert_list_filters_by_severity_protocol_class_service_rule_addresses_and_port(tmp_path):
    db_path = _alert_list_database(tmp_path)

    def rules(**chosen):
        return [row["rule"] for row in alerts(db_path, filters=AlertFilter(**chosen))["rows"]]

    assert rules(severities=(1,)) == ["2030387"]
    assert rules(severities=(1, 3)) == ["2030387", "116:444", "2001119"]
    # In any case.
    assert rules(protocol="udp") == ["2030387", "2001119"]
    assert rules(classification="not suspicious traffic") == ["2001119"]
    assert rules(service="DNS") == ["2001119"]
    assert rules(rule=parse_rule("116:444")) == ["116:444"]
    assert rules(rule=parse_rule("2001119")) == ["2001119"]
    assert rules(rule=parse_rule("1:2001119:2")) == []
    assert rules(source=parse_network("192.168.50.122")) == ["116:444"]
    assert rules(source=parse_network("192.168.50.")) == ["116:444", "2001119"]
    # An IPv6 address stored written out in full is in its network.
    assert rules(source=parse_network("fe80::/10")) == ["2030387"]
    assert rules(destination=parse_network("ff02::fb")) == ["2030387"]
    # Either side's port.
    assert rules(port=53) == ["2001119"]
    assert rules(port=5353) == ["2030387"]
    assert rules(until_ms=_ms(2026, 11, 3, 12, 39, 49)) == ["116:444", "2001119"]
    assert rules(engine="suricata", severities=(3,)) == ["2001119"]


def test_the_address_filter_takes_its_alerts_from_it_and_to_it(tmp_path):
    db_path = _alert_list_database(tmp_path)

    def rules(address):
        chosen = AlertFilter(address=parse_address(address))
        return [row["rule"] for row in alerts(db_path, filters=chosen)["rows"]]

    # From it (Snort's) and to it (Suricata's), the newest first.
    assert rules("192.168.50.122") == ["116:444", "2001119"]
    assert rules("192.168.50.1") == ["2001119"]
    # An IPv6 address stored written out in full.
    assert rules("fe80::2d37:6cf4:f5c8:64f7") == ["2030387"]
    assert rules("192.168.50.7") == []
    ipv6 = selection_export(
        db_path, AlertFilter(engine="suricata", address="fe80::2d37:6cf4:f5c8:64f7"), rule_intelligence=None,
    )
    assert ipv6["filename"].endswith("_fe80--2d37-6cf4-f5c8-64f7.json")

    # Its file (the Devices page's): its alerts up to where both engines'
    # are stored (12:00:02), named with its address.
    device_db = tmp_path / "device.db"
    _database(device_db, [
        _alert("snort", _ms(2026, 11, 3, 12, 0, 1), *IPV4_OPTION, src_addr="192.168.50.165"),
        _alert("suricata", _ms(2026, 11, 3, 12, 0, 1, 500_000), *PADDING, dst_addr="192.168.50.165"),
        _alert("suricata", _ms(2026, 11, 3, 12, 0, 2), *PADDING, src_addr="192.168.50.7"),
        _alert("snort", _ms(2026, 11, 3, 12, 0, 3), *IPV4_OPTION, src_addr="192.168.50.165"),
        _alert("suricata", _ms(2026, 11, 3, 12, 0, 4), *PADDING, dst_addr="192.168.50.7"),
    ])
    built = selection_export(
        device_db, AlertFilter(address="192.168.50.165", since_ms=_ms(2026, 11, 3, 12)), rule_intelligence=None,
    )
    assert built["filename"] == "snort_suricata_combined_20261103_1200_2seconds_192.168.50.165.json"
    assert built["alerts"] == {"snort": 1, "suricata": 1}


def test_alerts_and_packets_carry_no_label_even_with_a_lab_attacker(tmp_path, monkeypatch):
    import ids.dashboard_data as dashboard_data

    # The labels "lab attack" and "background" were removed (13 Nov 2026):
    # a known lab attacker changes nothing in the rows or the file.
    phases = tmp_path / "lab_phases.json"
    phases.write_text(json.dumps({"1": {"attacker_ip": "192.168.50.122"}}))
    monkeypatch.setattr(dashboard_data, "LAB_PHASES_FILE", phases)
    db_path = _alert_list_database(tmp_path)

    assert all("label" not in row for row in alerts(db_path)["rows"])
    packet_db = tmp_path / "packets.db"
    _database(packet_db, _one_packet_alerts())
    built = selection_export(packet_db, AlertFilter(engine="snort"), rule_intelligence=None)
    assert all("label" not in packet for packet in json.loads(built["json"])["packets"])


def test_last_n_takes_the_newest_and_its_pages_stop_there(tmp_path):
    db_path = _alert_list_database(tmp_path)

    def page(number):
        return alerts(db_path, filters=AlertFilter(last=2), page=number, page_size=1)

    assert (page(1)["total"], page(1)["matching"], page(1)["pages"]) == (2, 3, 2)
    assert [row["rule"] for row in page(1)["rows"]] == ["2030387"]
    assert [row["rule"] for row in page(2)["rows"]] == ["116:444"]
    # Past the last page: the last page, which still stops at the second.
    assert [row["rule"] for row in page(5)["rows"]] == ["116:444"]
    assert alerts(db_path, filters=AlertFilter(last=10))["total"] == 3


def test_the_rule_and_address_filters_say_what_they_take():
    assert parse_rule(" ") is None
    assert parse_rule("1:2001119:6") == (1, 2001119, 6)
    with pytest.raises(ValueError, match="^rule must be a SID, GID:SID or GID:SID:Rev"):
        parse_rule("ET 2001119")
    assert parse_network("") == ""
    assert parse_network("10.") == "10.0.0.0/8"
    assert parse_network("192.168.50.*") == "192.168.50.0/24"
    assert parse_network(" 192.168.50.7/24 ") == "192.168.50.0/24"
    assert parse_network("fe80::1") == "fe80::1/128"
    with pytest.raises(ValueError, match="^source must be an address or a network"):
        parse_network("router", "source")
    assert parse_address(" ") == ""
    assert parse_address(" 192.168.50.165 ") == "192.168.50.165"
    assert parse_address("fe80:0000:0000:0000:0000:0000:0000:0001") == "fe80::1"
    with pytest.raises(ValueError, match="^address must be one address"):
        parse_address("192.168.50.0/24")


def test_the_filters_offer_the_stored_protocols_classes_and_services(tmp_path):
    db_path = _alert_list_database(tmp_path)

    # The most common first; "none" and "unknown" say nothing.
    assert filter_values(db_path) == {
        "protocols": ["UDP", "IP"], "classes": ["Not Suspicious Traffic"], "services": ["dns"],
        "apps": ["IGMP"],
    }


def _timeline_database(tmp_path):
    """Snort's alerts at 12:00:01, :02 and :03, Suricata's at 12:00:01.5,
    :02.5 and :04: both engines are stored up to 12:00:02."""
    db_path = tmp_path / "ids_live.db"
    _database(db_path, [
        *(_alert("snort", _ms(2026, 11, 3, 12, 0, second), *IPV4_OPTION) for second in (1, 2, 3)),
        *(
            _alert("suricata", _ms(2026, 11, 3, 12, 0, second, micro), *PADDING)
            for second, micro in ((1, 500_000), (2, 500_000), (4, 0))
        ),
    ])
    return db_path


def test_a_selection_of_both_engines_stops_at_the_latest_complete_time(tmp_path):
    db_path = _timeline_database(tmp_path)
    complete = _ms(2026, 11, 3, 12, 0, 2)

    assert selection(db_path, AlertFilter()) == {
        "alerts": {"snort": 2, "suricata": 1}, "total": 3,
        "first_ms": _ms(2026, 11, 3, 12, 0, 1), "last_ms": complete,
        "complete_end_ms": complete, "max_alerts": 150_000,
    }
    # The newest of each engine, or the newest two together.
    assert selection(db_path, AlertFilter(last=1, each=True))["alerts"] == {"snort": 1, "suricata": 1}
    assert selection(db_path, AlertFilter(last=2))["first_ms"] == _ms(2026, 11, 3, 12, 0, 1, 500_000)
    # One engine's alerts need no waiting for the other's.
    snort = selection(db_path, AlertFilter(engine="snort"))
    assert (snort["alerts"], snort["last_ms"], snort["complete_end_ms"]) == (
        {"snort": 3}, _ms(2026, 11, 3, 12, 0, 3), None,
    )
    assert selection(db_path, AlertFilter(severities=(1,)))["total"] == 0
    # An earlier end (the Devices page's last update) is where it stops.
    earlier = selection(db_path, AlertFilter(until_ms=_ms(2026, 11, 3, 12, 0, 1, 500_000)))
    assert (earlier["total"], earlier["complete_end_ms"]) == (2, _ms(2026, 11, 3, 12, 0, 1, 500_000))


def test_the_download_holds_the_chosen_alerts_and_their_span(tmp_path):
    db_path = _timeline_database(tmp_path)

    built = selection_export(db_path, AlertFilter(last=1, each=True), rule_intelligence=None)

    assert built["filename"] == "snort_suricata_combined_20261103_1200_last1each.json"
    assert built["alerts"] == {"snort": 1, "suricata": 1}
    assert (built["start_ms"], built["end_ms"]) == (_ms(2026, 11, 3, 12, 0, 1), _ms(2026, 11, 3, 12, 0, 2))
    document = json.loads(built["json"])
    assert document["alerts"] == built["alerts"]
    assert document["window"] == {
        "start": "2026-11-03T12:00:01+05:00", "end": "2026-11-03T12:00:02+05:00", "length": "1 second",
    }
    # A time range is the window, to the newest alert with one engine.
    ranged = selection_export(
        db_path, AlertFilter(engine="snort", since_ms=_ms(2026, 11, 3, 12)), rule_intelligence=None,
    )
    assert ranged["filename"] == "snort_combined_20261103_1200_3seconds.json"
    assert json.loads(ranged["json"])["window"]["length"] == "3 seconds"
    assert ranged["alerts"] == {"snort": 3}
    assert selection_export(db_path, AlertFilter(severities=(1,)), rule_intelligence=None) is None
    with pytest.raises(TooManyAlerts):
        selection_export(db_path, AlertFilter(engine="snort"), rule_intelligence=None, max_alerts=2)


DNS_SPOOF = "PROTOCOL-DNS SPOOF query response with TTL of 1 min. and no authority"
DNS_REFUSED = "ET DNS Standard query response, Refused"


def _one_packet_alerts():
    """Snort's and Suricata's alerts on one DNS answer, and Snort's ARP check
    in the same millisecond."""
    second = _ms(2026, 11, 3, 12, 40, 8)
    snort = {
        "timestamp": "11/03-12:40:08.000100", "proto": "UDP",
        "src_addr": "192.168.50.1", "src_port": 53, "dst_addr": "192.168.50.122", "dst_port": 50160,
        "gid": 1, "sid": 254, "rev": 16, "msg": DNS_SPOOF,
    }
    # The same packet, 50 microseconds later by Suricata's clock.
    suricata = {
        "timestamp": "2026-11-03T12:40:08.000150+0500", "proto": "UDP",
        "src_ip": "192.168.50.1", "src_port": 53, "dest_ip": "192.168.50.122", "dest_port": 50160,
        "alert": {"gid": 1, "signature_id": 2001119, "rev": 6, "signature": DNS_REFUSED},
    }
    # Snort's ARP check has no IP addresses: never on one packet with Suricata's.
    arp = {"timestamp": "11/03-12:40:08.000120", "proto": "ARP", "gid": 112, "sid": 1, "rev": 1}
    return [
        _alert("snort", second, 1, 254, DNS_SPOOF, raw_json=json.dumps(snort)),
        _alert("suricata", second, 1, 2001119, DNS_REFUSED, raw_json=json.dumps(suricata)),
        _alert("snort", second, 112, 1, "(arp_spoof) unicast ARP request", raw_json=json.dumps(arp)),
    ]


def test_alert_list_marks_the_alerts_both_engines_raised_on_one_packet(tmp_path):
    db_path = tmp_path / "ids_live.db"
    _database(db_path, _one_packet_alerts())

    marks = {(row["engine"], row["sid"]): row["both"] for row in alerts(db_path)["rows"]}
    assert marks == {("snort", 254): True, ("suricata", 2001119): True, ("snort", 1): False}
    # Each engine's own list marks them the same way.
    assert [row["both"] for row in alerts(db_path, engine="suricata")["rows"]] == [True]
    # With one engine there is nothing to share a packet with.
    assert not any(row["both"] for row in alerts(db_path, engines=("snort",))["rows"])


def test_alert_list_names_each_packet_and_keeps_its_rows_together(tmp_path):
    db_path = tmp_path / "ids_live.db"
    _database(db_path, _one_packet_alerts())

    rows = alerts(db_path)["rows"]

    # The DNS answer's two alerts share a packet, named by the UID of the
    # first stored, and sit together, Snort's first; the ARP alert is a
    # packet of its own.
    by_rule = {(row["engine"], row["sid"]): row["packet"] for row in rows}
    first = min((row for row in rows if row["sid"] in (254, 2001119)), key=lambda row: row["id"])
    assert by_rule[("snort", 254)] == by_rule[("suricata", 2001119)] == first["uid"]
    assert re.fullmatch(r"[0-9A-HJKMNP-TV-Z]{7}", first["uid"])
    assert by_rule[("snort", 1)] not in (by_rule[("snort", 254)],)
    shared = [index for index, row in enumerate(rows) if row["packet"] == by_rule[("snort", 254)]]
    assert shared[1] - shared[0] == 1
    assert [rows[index]["engine"] for index in shared] == ["snort", "suricata"]
    # Each engine's own list gives the packet the same name.
    assert alerts(db_path, engine="suricata")["rows"][0]["packet"] == by_rule[("snort", 254)]


def test_one_alert_comes_with_its_packet_as_the_combined_json_gives_it(tmp_path):
    db_path = tmp_path / "ids_live.db"
    _database(db_path, _one_packet_alerts())

    detail = alert_detail(db_path, 2, rule_intelligence=None)

    alert = detail["alert"]
    assert (alert["engine"], alert["sid"], alert["both"]) == ("suricata", 2001119, True)
    # Snort's alert on the same packet, whose UID names the packet.
    assert [(row["engine"], row["sid"]) for row in detail["same_packet"]] == [("snort", 254)]
    assert alert["packet"] == detail["same_packet"][0]["uid"]
    # One packet, with both engines' parts.
    [packet] = detail["packets"]
    assert "snort" in packet and "suricata" in packet
    # Each alert's record as its engine wrote it, the alert's first.
    stored = {
        row_id: json.loads(raw)
        for row_id, raw in sqlite3.connect(db_path).execute("SELECT id, raw_json FROM alerts")
    }
    assert [(raw["id"], raw["engine"]) for raw in detail["raw"]] == [(2, "suricata"), (1, "snort")]
    assert [raw["record"] for raw in detail["raw"]] == [stored[2], stored[1]]
    assert detail["raw"][0]["uid"] == alert["uid"]
    # A DNS answer, not a TLS connection: nothing to name.
    assert detail["connection"] is None
    # The ARP alert is alone on its packet.
    arp = alert_detail(db_path, 3, rule_intelligence=None)
    assert [raw["id"] for raw in arp["raw"]] == [3]
    assert (arp["alert"]["both"], arp["same_packet"], len(arp["packets"])) == (False, [], 1)
    assert alert_detail(db_path, 99, rule_intelligence=None) is None
    # Not an engine this machine runs.
    assert alert_detail(db_path, 1, rule_intelligence=None, engines=("suricata",)) is None


def test_rule_pairs_are_the_last_hours_rules_on_one_packet(tmp_path):
    db_path = tmp_path / "ids_live.db"
    later = _ms(2026, 11, 3, 12, 45)
    _database(db_path, [
        *_one_packet_alerts(),
        # Both engines' newest alerts: the last hour ends the second before.
        _alert("snort", later, *IPV4_OPTION),
        _alert("suricata", later, 1, 2200007, "SURICATA IPv4 padding required"),
    ])

    found = rule_pairs(db_path)

    assert (found["start_ms"], found["end_ms"]) == (later - 3_601_000, later - 1_000)
    assert found["pairs"] == [{
        "snort": {"gid": 1, "sid": 254, "rev": 16, "message": DNS_SPOOF},
        "suricata": {"gid": 1, "sid": 2001119, "rev": 6, "message": DNS_REFUSED},
        "packets": 1,
    }]
    assert rule_pairs(db_path, engines=("snort",))["pairs"] == []
    empty = tmp_path / "empty.db"
    _database(empty, [])
    assert rule_pairs(empty) == {"start_ms": None, "end_ms": None, "pairs": []}


def test_alert_search_finds_a_rule_without_a_revision(tmp_path):
    db_path = tmp_path / "ids_live.db"
    _database(db_path, [_alert("snort", _ms(2026, 11, 3, 12, 39), *IPV4_OPTION, rev=None)])

    assert [row["rule"] for row in alerts(db_path, search="116:444")["rows"]] == ["116:444"]


def _proc(tmp_path, processes):
    """A /proc with these command lines."""
    proc = tmp_path / "proc"
    for pid, arguments in processes.items():
        (proc / pid).mkdir(parents=True)
        (proc / pid / "cmdline").write_bytes(b"\0".join(arguments) + b"\0")
    # Not a process.
    (proc / "self").mkdir(parents=True, exist_ok=True)
    return proc


def test_status_shows_what_runs_and_when_the_collector_last_stored(tmp_path):
    db_path = _alert_list_database(tmp_path)
    state_file = tmp_path / "ids_collector_state.json"
    state_file.write_text("{}")
    os.utime(state_file, (1793789000, 1793789000))
    proc = _proc(tmp_path, {
        "5762": [b"/usr/local/bin/snort", b"-c", b"/usr/local/etc/snort/snort.lua", b"-i", b"ens38"],
        "5822": [b"/usr/bin/suricata", b"-D", b"--af-packet"],
        "10543": [b".venv/bin/python", b"src/live_dual_collector.py"],
    })

    data = status(db_path, state_file, _sources(tmp_path), alert_retention=50000, proc_dir=proc)

    assert data["running"] == {"snort": True, "suricata": True, "collector": True}
    assert data["collector_saved_ms"] == 1793789000000
    # One second before Snort's newest alert, as on the Overview.
    assert data["complete_end_ms"] == _ms(2026, 11, 3, 12, 39, 48)
    assert data["alert_retention"] == 50000
    # The engines as the Overview has them.
    assert data["engines"]["snort"] == {
        "newest_ms": _ms(2026, 11, 3, 12, 39, 49),
        "alerts": 1,
        "oldest_ms": _ms(2026, 11, 3, 12, 39, 49),
        "rules": 48661,
        "home_net": "192.168.50.0/24",
        "external_net": "!$HOME_NET",
        "unmatched_lab_attackers": ["192.168.50.141"],
    }
    assert data["engines"] == overview(db_path, _sources(tmp_path))["engines"]
    assert abs(data["checked_ms"] - time.time() * 1000) < 60_000
    assert json.loads(json.dumps(data)) == data


def test_status_when_parts_are_stopped(tmp_path):
    db_path = _alert_list_database(tmp_path)
    # A command that only names the collector's file is not the collector.
    proc = _proc(tmp_path, {"7": [b"grep", b"live_dual_collector.py"], "8": [b""]})

    data = status(db_path, tmp_path / "no_state.json", proc_dir=proc)

    assert data["running"] == {"snort": False, "suricata": False, "collector": False}
    assert data["collector_saved_ms"] is None
    # No /proc to read: not known.
    assert status(db_path, None, proc_dir=tmp_path / "missing")["running"] is None


def test_live_chart_moves_with_the_clock_and_each_line_ends_where_its_engine_is_stored(tmp_path):
    db_path = tmp_path / "ids_live.db"
    _database(
        db_path,
        [
            _alert("suricata", _ms(2026, 11, 5, 11, 45, 10), *PADDING),
            _alert("suricata", _ms(2026, 11, 5, 11, 45, 40), *PADDING),
            _alert("snort", _ms(2026, 11, 5, 11, 50, 10), *IPV4_OPTION),
            _alert("snort", _ms(2026, 11, 5, 11, 58, 5), *IPV4_OPTION),
            _alert("suricata", _ms(2026, 11, 5, 12, 0, 5), *PADDING),
            _alert("suricata", _ms(2026, 11, 5, 12, 0, 31), *PADDING),
        ],
    )

    data = live(db_path, now=datetime(2026, 11, 5, 12, 0, 45, tzinfo=PKT))

    # The last 15 minutes in whole half minutes, from the one that starts
    # before them.
    assert (data["checked_ms"], data["window_ms"], data["start_ms"], data["step_ms"]) == (
        _ms(2026, 11, 5, 12, 0, 45), 900_000, _ms(2026, 11, 5, 11, 45, 30), 30_000,
    )
    # Snort's alerts are stored up to its newest one, in the 11:58:00 step,
    # so its counts end before that step; Suricata's run up to 12:00:30.
    snort, suricata = data["alerts"]["snort"], data["alerts"]["suricata"]
    assert (len(snort), len(suricata)) == (25, 30)
    assert [index for index, value in enumerate(snort) if value] == [9]
    assert [index for index, value in enumerate(suricata) if value] == [0, 29]
    assert json.loads(json.dumps(data)) == data
    # Ten seconds on, the same steps have the same counts.
    later = live(db_path, now=datetime(2026, 11, 5, 12, 0, 55, tzinfo=PKT))
    assert (later["start_ms"], later["alerts"]) == (data["start_ms"], data["alerts"])


def test_live_chart_without_recent_alerts(tmp_path):
    now = datetime(2026, 11, 5, 12, 0, 45, tzinfo=PKT)
    # Alerts from 3 November only, then none at all: no line in view.
    assert live(_alert_list_database(tmp_path), now=now)["alerts"] == {"snort": [], "suricata": []}
    db_path = tmp_path / "empty.db"
    _database(db_path, [])
    assert live(db_path, now=now)["alerts"] == {"snort": [], "suricata": []}


def test_export_window_ends_at_the_latest_complete_time(tmp_path):
    db_path = _alert_list_database(tmp_path)
    complete = _ms(2026, 11, 3, 12, 39, 48)

    window = export_window(db_path, "15 minutes")
    chosen = export_window(db_path, "5 minutes", _ms(2026, 11, 3, 12, 30))
    later = export_window(db_path, "5 minutes", _ms(2026, 11, 3, 13, 0))

    assert window == {
        "start_ms": complete - 900_000, "end_ms": complete,
        "complete_end_ms": complete, "moved_back": False,
        "stored_alerts": window["stored_alerts"], "max_alerts": 150_000, "from_archive": False,
    }
    assert (chosen["start_ms"], chosen["end_ms"], chosen["moved_back"]) == (
        _ms(2026, 11, 3, 12, 25), _ms(2026, 11, 3, 12, 30), False,
    )
    assert (later["end_ms"], later["moved_back"]) == (complete, True)
    empty = tmp_path / "empty.db"
    _database(empty, [])
    assert export_window(empty, "15 minutes") is None


def test_combined_export_gives_the_file_and_its_counts(tmp_path):
    db_path = _alert_list_database(tmp_path)

    built = combined_export(
        db_path, _ms(2026, 11, 3, 12, 30), _ms(2026, 11, 3, 12, 45), "15 minutes",
        rule_intelligence=None,
    )

    assert built["filename"] == "snort_suricata_combined_20261103_1230_15min.json"
    assert built["alerts"] == {"snort": 1, "suricata": 2}
    assert (built["packets"], built["both_engine_packets"]) == (3, 0)
    assert json.loads(built["json"])["alerts"] == built["alerts"]


def test_a_machine_running_one_engine_shows_only_that_engine(tmp_path):
    """IDS_ENGINES=suricata: Snort's alerts stored before neither show nor
    hold the latest complete time back at Snort's newest alert."""
    db_path = _alert_list_database(tmp_path)
    proc = _proc(tmp_path, {
        "5822": [b"/usr/bin/suricata", b"-D", b"--af-packet"],
        "10543": [b".venv/bin/python", b"src/live_dual_collector.py"],
    })
    sources = {"suricata": _sources(tmp_path)["suricata"]}
    only = ("suricata",)

    data = overview(db_path, sources, engines=only)
    state = status(db_path, None, sources, proc_dir=proc, engines=only)
    chart = live(db_path, now=datetime(2026, 11, 3, 12, 45, tzinfo=PKT), engines=only)
    window = export_window(db_path, "1 hour", engines=only)
    listed = alerts(db_path, engines=only)
    exported = combined_export(
        db_path, window["start_ms"], window["end_ms"], "1 hour", rule_intelligence=None,
        engines=only,
    )

    # One second before Suricata's newest alert (12:40:08), not Snort's (12:39:49).
    complete = _ms(2026, 11, 3, 12, 40, 7)
    assert data["complete_end_ms"] == state["complete_end_ms"] == window["end_ms"] == complete
    assert list(data["engines"]) == list(state["engines"]) == ["suricata"]
    assert list(data["last_day"]["alerts"]) == list(data["top_rules"]["rules"]) == ["suricata"]
    # The last hour ends there too, so it has one of Suricata's two alerts.
    assert data["last_hour"]["alerts"] == {"suricata": 1}
    assert (data["last_hour"]["packets"], data["last_hour"]["snort_only"]) == (1, 0)
    assert list(chart["alerts"]) == ["suricata"]
    assert state["running"] == {"suricata": True, "collector": True}
    assert listed["total"] == 2
    assert {row["engine"] for row in listed["rows"]} == {"suricata"}
    assert exported["alerts"] == {"suricata": 1}


def _schema_database(path, times):
    """A database as the collector makes it, a Suricata alert at each time."""
    from ids.db import connect_database, insert_alert_batch
    from ids.schema import ensure_schema

    connection = connect_database(path)
    ensure_schema(connection)
    insert_alert_batch(connection, [
        {
            "engine": "suricata", "event_ts_utc": at, "gid": 1, "sid": 2200007, "rev": 2,
            "msg": "SURICATA IPv4 padding required", "rule_key": "suricata:1:2200007:2",
            "raw_json": "{}", "event_hash": f"hash-{number}",
        }
        for number, at in enumerate(times)
    ])
    return connection


def test_an_export_takes_the_alerts_that_left_the_database_from_the_archive(tmp_path):
    from ids.alert_archive import archive_old_alerts

    db_path = tmp_path / "ids.db"
    times = [_ms(2026, 11, 13, 10, minute) for minute in (1, 2, 3, 4)]
    connection = _schema_database(db_path, times)
    archive = tmp_path / "archive"
    archive_old_alerts(connection, 2, archive, days=30, zip_days=10)
    connection.close()
    start, end = _ms(2026, 11, 13, 10, 0), _ms(2026, 11, 13, 10, 5)

    window = export_window(db_path, "5 minutes", end, archive_dir=archive)
    built = combined_export(db_path, start, end, "5 minutes", rule_intelligence=None, archive_dir=archive)

    # The window ends at the latest complete time, just before the 10:04
    # alert: of the database's two, it holds the 10:03 one.
    assert (window["stored_alerts"], window["from_archive"]) == (1, True)
    # Two from the archive, two from the database.
    assert built["alerts"] == {"suricata": 4}
    assert combined_export(db_path, start, end, "5 minutes", rule_intelligence=None)["alerts"] == {
        "suricata": 2,
    }


def test_an_export_with_more_alerts_than_it_may_hold_is_refused_before_it_is_built(tmp_path):
    from ids.alert_archive import TooManyAlerts, archive_old_alerts

    db_path = tmp_path / "ids.db"
    connection = _schema_database(db_path, [_ms(2026, 11, 13, 10, minute) for minute in (1, 2, 3, 4)])
    start, end = _ms(2026, 11, 13, 10, 0), _ms(2026, 11, 13, 10, 5)

    with pytest.raises(TooManyAlerts, match="holds 4 alerts; one export holds at most 3"):
        combined_export(db_path, start, end, "5 minutes", rule_intelligence=None, max_alerts=3)

    # Over the limit only with the archive's alerts.
    archive = tmp_path / "archive"
    archive_old_alerts(connection, 2, archive, days=30, zip_days=10)
    connection.close()
    with pytest.raises(TooManyAlerts, match="more than 3 alerts"):
        combined_export(
            db_path, start, end, "5 minutes", rule_intelligence=None, archive_dir=archive, max_alerts=3,
        )


def test_the_charts_get_the_times_the_machine_was_off_that_overlap_them(tmp_path):
    path = tmp_path / "ids.db"
    end_time = _ms(2026, 11, 10, 12, 0)
    _database(path, [_alert("snort", end_time, *IPV4_OPTION), _alert("suricata", end_time, *PADDING)])
    off = [(_ms(2026, 11, 7, 17, 47), _ms(2026, 11, 10, 11, 21))]

    data = overview(path, {}, off_periods=off)

    # Whole, though each began before the window.
    whole = [[_ms(2026, 11, 7, 17, 47), _ms(2026, 11, 10, 11, 21)]]
    assert data["last_day"]["off"] == whole
    assert data["last_hour"]["off"] == whole
    assert live(path, now=datetime(2026, 11, 10, 11, 25, tzinfo=PKT), off_periods=off)["off"] == whole
    assert live(path, now=datetime(2026, 11, 10, 12, 0, tzinfo=PKT), off_periods=off)["off"] == []


def test_the_status_gives_each_engines_drops_from_its_statistics(tmp_path):
    path = tmp_path / "ids.db"
    _database(path, [])
    perf = tmp_path / "perf_monitor_base.csv"
    perf.write_text(f"#timestamp,daq.received,daq.dropped\n{int(time.time()) - 30},40,1\n")

    capture = status(
        path, None, {}, proc_dir=tmp_path,
        stats_files={"snort": perf, "suricata": tmp_path / "missing.log"},
    )["capture"]

    assert capture == {"snort": {"packets": 40, "dropped": 1, "minutes": 1}, "suricata": None}
