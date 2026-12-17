from __future__ import annotations

import json
import sqlite3
from contextlib import closing

import pytest

from dashboard_api import create_app
from ids.db import connect_database
from ids.device_names import set_name
from ids.devices import chart_step_ms, device_screen, is_device
from ids.schema import ensure_schema
from ids.tls_fingerprints import fingerprint_list, handshake, record_handshakes, set_label
from test_tls_fingerprints import _events, _intel_db

HOUR = 3_600_000
PHONE = "192.168.50.120"
ROUTER_V6 = "fe80::bafb:b3ff:fec0:bb28"


def _database(tmp_path):
    """The tables, with Suricata's records of .120's and .121's TLS
    handshakes; and when their newest was."""
    path = tmp_path / "ids_live.db"
    conn = connect_database(path)
    ensure_schema(conn)
    record_handshakes(conn, [handshake(event) for event in _events("tls")])
    conn.commit()
    conn.close()
    return path, max(row["last_seen_ms"] for row in fingerprint_list(path)["fingerprints"])


def _store(path, alerts):
    with sqlite3.connect(path) as conn:
        conn.executemany(
            "INSERT INTO alerts (engine, event_ts_utc, gid, sid, rev, msg, src_addr, dst_addr, app) "
            "VALUES (:engine, :time, :gid, :sid, 1, :msg, :src, :dst, :app)",
            alerts,
        )
    conn.close()


def _alert(engine, time, sid, src, dst, msg="a rule", gid=1, app=None):
    return {"engine": engine, "time": time, "gid": gid, "sid": sid, "msg": msg, "src": src, "dst": dst, "app": app}


@pytest.fixture
def lab(tmp_path):
    """Alerts of the phone (.120), the router's IPv6 address (stored
    written out in full, and named) and addresses that are no device, an
    hour before the fingerprints' newest handshake."""
    path, newest = _database(tmp_path)
    now = newest + HOUR
    alerts = [
        _alert("suricata", now - 10 * 60_000, 2009208, PHONE, "128.14.7.214", "ET MALWARE Conficker"),
        _alert("suricata", now - 9 * 60_000, 2009208, "128.14.7.214", PHONE, "ET MALWARE Conficker"),
        _alert("suricata", now - 8 * 60_000, 2009208, "128.14.7.214", PHONE, "ET MALWARE Conficker"),
        _alert("snort", now - 7 * 60_000, 59597, PHONE, "57.144.148.3", "SERVER-OTHER WolfSSL", app="Facebook"),
        _alert("snort", now - 6 * 60_000, 65062, PHONE, "192.168.50.1", "SERVER-OTHER ntpd", app="NTP"),
        _alert("snort", now - 5 * 60_000, 444, PHONE, "224.0.0.22", "(ipv4) IPv4 option set", gid=116, app="IGMP"),
        _alert(
            "suricata", now - 4 * 60_000, 2030387, "fe80:0000:0000:0000:bafb:b3ff:fec0:bb28",
            "ff02:0000:0000:0000:0000:0000:0000:000c", "ET EXPLOIT multicast",
        ),
        # Before the window: left out.
        _alert("suricata", now - 2 * 24 * HOUR, 2009208, PHONE, "128.14.7.214", "ET MALWARE Conficker"),
    ]
    _store(path, alerts)
    set_name(path, PHONE, "Phone", now_ms=now)
    set_name(path, ROUTER_V6, "Router", now_ms=now)
    set_name(path, "192.168.50.143", "PC", now_ms=now)
    return path, now


def test_only_lab_ipv4_addresses_are_devices():
    assert is_device("192.168.50.165")
    assert is_device("169.254.10.20")
    for address in (
        "224.0.0.22", "192.168.50.255", "255.255.255.255", "8.8.8.8", "0.0.0.0", "", None, "x",
        # IPv6: none, the lab's own link-local and private ones too.
        "fe80:0000:0000:0000:bafb:b3ff:fec0:bb28", ROUTER_V6, "fd00::1", "ff02::c",
    ):
        assert not is_device(address)


def test_the_chart_has_at_most_sixty_steps():
    assert chart_step_ms(5 * 60_000) == 10_000
    assert chart_step_ms(HOUR) == 60_000
    assert chart_step_ms(24 * HOUR) == 30 * 60_000
    assert chart_step_ms(7 * 24 * HOUR) == 3 * HOUR


def test_the_devices_are_the_lab_addresses_with_alerts_fingerprints_or_names(lab):
    path, now = lab

    page = device_screen(path, length="1 day", now_ms=now)

    listed = {device["address"]: device for device in page["devices"]}
    # The router's IPv6 address is none, though it has an alert and a name;
    # nor are the internet, multicast and broadcast addresses.
    assert set(listed) == {PHONE, "192.168.50.1", "192.168.50.121", "192.168.50.143"}
    assert listed[PHONE]["alerts"] == 6
    assert listed[PHONE]["name"] == {"name": "Phone", "kind": "given"}
    assert listed["192.168.50.143"]["alerts"] == 0
    # The most alerts first.
    assert page["devices"][0]["address"] == PHONE
    assert page["device"] is None


def test_a_device_page_has_its_alerts_activity_apps_and_fingerprints(lab):
    path, now = lab

    device = device_screen(path, PHONE, length="1 day", now_ms=now)["device"]

    assert device["name"] == {"name": "Phone", "kind": "given"}
    assert device["totals"] == {
        "snort": {"alerts": 3, "from": 3, "to": 0},
        "suricata": {"alerts": 3, "from": 1, "to": 2},
    }
    assert device["last_ms"] == now - 5 * 60_000
    first = device["rules"][0]
    assert (first["engine"], first["rule"], first["alerts"], first["from"], first["to"]) == (
        "suricata", "2009208", 3, 1, 2,
    )
    assert {rule["rule"] for rule in device["rules"]} == {"2009208", "59597", "65062", "116:444"}
    # Each rule with when its newest alert was.
    assert first["last_ms"] == now - 8 * 60_000
    assert {rule["rule"]: rule["last_ms"] for rule in device["rules"]}["116:444"] == now - 5 * 60_000
    assert device["peers"][0] == {"address": "128.14.7.214", "alerts": 3}
    assert {"address": "192.168.50.1", "alerts": 1} in device["peers"]
    # Each app with when its newest alert was, and the minutes it had one in.
    assert device["apps"] == [
        {"name": "Facebook", "alerts": 1, "last_ms": now - 7 * 60_000, "minutes": 1},
        {"name": "IGMP", "alerts": 1, "last_ms": now - 5 * 60_000, "minutes": 1},
        {"name": "NTP", "alerts": 1, "last_ms": now - 6 * 60_000, "minutes": 1},
    ]
    chart = device["chart"]
    assert chart["step_ms"] == 30 * 60_000
    assert sum(chart["alerts"]["snort"]) == 3 and sum(chart["alerts"]["suricata"]) == 3
    assert len(chart["alerts"]["snort"]) == len(chart["alerts"]["suricata"]) <= 50
    # Its fingerprints only, used in the window.
    assert device["fingerprints"] and {row["device"] for row in device["fingerprints"]} == {PHONE}


def test_an_alert_from_a_device_to_itself_counts_once(lab):
    path, now = lab
    _store(path, [
        _alert("snort", now - 3 * 60_000, 1000, PHONE, PHONE, "to itself"),
        _alert("snort", now - 2 * 60_000, 1001, None, PHONE, "from no address"),
    ])

    device = device_screen(path, PHONE, length="1 day", now_ms=now)["device"]

    assert device["totals"]["snort"] == {"alerts": 5, "from": 4, "to": 2}
    rules = {rule["rule"]: (rule["alerts"], rule["from"], rule["to"]) for rule in device["rules"]}
    assert rules["1000"] == (1, 1, 1)
    assert rules["1001"] == (1, 0, 1)
    assert sum(device["chart"]["alerts"]["snort"]) == 5


def test_the_device_list_is_the_same_counted_from_the_address_indexes(lab, monkeypatch):
    path, now = lab
    by_time = device_screen(path, length="1 day", now_ms=now)["devices"]

    # As in a window with more alerts than are read by time.
    monkeypatch.setattr("ids.devices.LIST_BY_TIME_UP_TO", 0)

    assert device_screen(path, length="1 day", now_ms=now)["devices"] == by_time


def test_a_device_page_reads_its_alerts_from_the_address_indexes_alone(lab, monkeypatch):
    path, now = lab
    connect = sqlite3.connect
    statements = []

    def traced(*args, **kwargs):
        conn = connect(*args, **kwargs)
        conn.set_trace_callback(statements.append)
        return conn

    monkeypatch.setattr("ids.devices.sqlite3.connect", traced)
    device = device_screen(path, PHONE, length="1 day", now_ms=now)["device"]

    # The statement that reads its alerts, as it ran (its values written in).
    start = "INSERT INTO temp.device_alerts "
    (read,) = [" ".join(statement.split()) for statement in statements if start in " ".join(statement.split())]
    with closing(connect(path)) as conn:
        plan = [row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + read.split(start, 1)[1])]
    # Each side from its address index, without reading the alerts.
    assert [step.split(" (")[0] for step in plan if step.startswith(("SCAN alerts", "SEARCH alerts"))] == [
        "SEARCH alerts USING COVERING INDEX idx_alerts_src_addr",
        "SEARCH alerts USING COVERING INDEX idx_alerts_dst_addr",
    ]
    # Each rule's message, read from its newest alert.
    assert {rule["rule"]: rule["message"] for rule in device["rules"]} == {
        "2009208": "ET MALWARE Conficker",
        "59597": "SERVER-OTHER WolfSSL",
        "65062": "SERVER-OTHER ntpd",
        "116:444": "(ipv4) IPv4 option set",
    }


def test_a_device_page_has_the_services_it_reached_in_the_window(lab, tmp_path):
    path, now = lab
    shakes = [
        # YouTube's two sites: the service once, at the newer.
        (now - 20 * 60_000, "www.youtube.com"),
        (now - 3 * 60_000, "i.ytimg.com"),
        (now - 9 * 60_000, "www.google.com"),
        (now - 9 * 60_000, "www.instagram.com"),
        # Again before the window: its last time is the one shown.
        (now - 3 * HOUR, "www.google.com"),
        # Of no known service: listed under its domain.
        (now - 1 * 60_000, "api.unknown.test"),
        # Only before the window: left out.
        (now - 2 * HOUR, "www.whatsapp.net"),
    ]
    with closing(sqlite3.connect(path)) as conn:
        record_handshakes(conn, [
            {"device": PHONE, "fingerprint": "t13d_test", "ja4": "t13d_test", "protocol": "tls",
             "site": site, "server": "203.0.113.5", "time_ms": time, "ja3s": "15af977ce25de452b96affa2addb1036"}
            for time, site in shakes
        ])
        conn.commit()

    intel = _intel_db(tmp_path)
    device = device_screen(path, PHONE, length="1 hour", now_ms=now, intel_db=intel)["device"]

    # The newest first, the same time by name; each with the minutes in the
    # window it reached one of its sites in (YouTube's two, not Google's
    # before the window).
    assert device["services"] == [
        {"name": "unknown.test", "last_ms": now - 1 * 60_000, "minutes": 1, "domain": True,
         "sites": ["api.unknown.test"]},
        {"name": "YouTube", "last_ms": now - 3 * 60_000, "minutes": 2},
        {"name": "Google", "last_ms": now - 9 * 60_000, "minutes": 1},
        {"name": "Instagram", "last_ms": now - 9 * 60_000, "minutes": 1},
    ]
    # Before the collector kept each site's minutes: not known.
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("DROP TABLE tls_site_minutes")
    device = device_screen(path, PHONE, length="1 hour", now_ms=now, intel_db=intel)["device"]
    assert [service["minutes"] for service in device["services"]] == [None, None, None, None]


def test_a_site_of_no_known_service_is_listed_under_its_domain():
    from ids.devices import site_domain

    assert site_domain("digitalapp.meezanbank.com") == "meezanbank.com"
    assert site_domain("meezanbank.com") == "meezanbank.com"
    # Under a country's second level, three labels.
    assert site_domain("x.daraz.com.pk") == "daraz.com.pk"
    assert site_domain("news.bbc.co.uk.") == "bbc.co.uk"
    assert site_domain("i.golootlo.pk") == "golootlo.pk"
    # An address given as the site is kept whole; a single label too.
    assert site_domain("1.1.1.1") == "1.1.1.1"
    assert site_domain("localhost") == "localhost"


def test_a_device_page_lists_every_address_it_talked_to_the_most_alerts_first(lab):
    path, now = lab
    _store(path, [
        _alert("suricata", now - 60_000, 2009208, PHONE, f"203.0.113.{number}")
        for number in range(1, 13)
        for _ in range(number)
    ])

    peers = device_screen(path, PHONE, length="1 day", now_ms=now)["device"]["peers"]

    # Every one, no longer only the ten with the most.
    assert {f"203.0.113.{number}" for number in range(1, 13)} <= {peer["address"] for peer in peers}
    assert len(peers) == 16
    assert [peer["address"] for peer in peers[:3]] == ["203.0.113.12", "203.0.113.11", "203.0.113.10"]
    assert [peer["alerts"] for peer in peers] == sorted((peer["alerts"] for peer in peers), reverse=True)


def _shake(fingerprint, time_ms):
    return {
        "device": PHONE, "fingerprint": fingerprint, "ja4": fingerprint, "protocol": "tls", "site": None,
        "server": None, "time_ms": time_ms, "ja3s": None, "flow_id": None,
    }


def test_each_program_has_the_minutes_any_of_its_fingerprints_was_used_in(lab):
    path, now = lab
    minute = now // 60_000 * 60_000 - 10 * 60_000
    with closing(connect_database(path)) as conn:
        record_handshakes(conn, [
            _shake("t13d_one", minute),
            # The same minute as the other fingerprint of its program: once.
            _shake("t13d_two", minute + 5_000),
            _shake("t13d_two", minute + 60_000),
            # A fingerprint no one named, and a minute before the window.
            _shake("t13d_other", minute),
            _shake("t13d_one", now - 2 * 24 * HOUR),
        ])
        conn.commit()
    set_label(path, "t13d_one", "Chrome", now_ms=now)
    set_label(path, "t13d_two", "Chrome", now_ms=now)

    device = device_screen(path, PHONE, length="1 day", now_ms=now)["device"]
    assert device["app_minutes"] == {"Chrome": 2}
    # Its connections in the window: not the one two days before.
    assert device["app_connections"] == {"Chrome": 3}
    # A minute from before the collector counted them: its count isn't known.
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("UPDATE tls_fingerprint_minutes SET connections = NULL WHERE fingerprint = 't13d_two' AND minute = ?",
                     (minute // 60_000 + 1,))
        conn.commit()
    device = device_screen(path, PHONE, length="1 day", now_ms=now)["device"]
    assert (device["app_minutes"], device["app_connections"]) == ({"Chrome": 2}, {})
    # Before the collector kept the minutes: none.
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("DROP TABLE tls_fingerprint_minutes")
    device = device_screen(path, PHONE, length="1 day", now_ms=now)["device"]
    assert (device["app_minutes"], device["app_connections"]) == ({}, {})


def test_a_program_used_in_the_window_before_its_minutes_were_kept_has_no_count(lab):
    path, now = lab
    minute = now // 60_000 * 60_000 - 10 * 60_000
    with closing(connect_database(path)) as conn:
        record_handshakes(conn, [_shake("t13d_one", minute), _shake("t13d_two", minute)])
        conn.commit()
        # t13d_two's minute, as if it was used before the minutes were kept.
        conn.execute("DELETE FROM tls_fingerprint_minutes WHERE fingerprint = 't13d_two'")
        conn.commit()
    set_label(path, "t13d_one", "Chrome", now_ms=now)
    set_label(path, "t13d_two", "Chrome", now_ms=now)

    device = device_screen(path, PHONE, length="1 day", now_ms=now)["device"]
    assert (device["app_minutes"], device["app_connections"]) == ({"Chrome": 1}, {})


def test_a_dashboard_started_before_the_collector_added_the_counts_shows_none(lab):
    path, now = lab
    minute = now // 60_000 * 60_000 - 10 * 60_000
    set_label(path, "t13d_one", "Chrome", now_ms=now)
    with closing(connect_database(path)) as conn:
        record_handshakes(conn, [_shake("t13d_one", minute)])
        conn.commit()
        # The table as the collector left it before it added the counts.
        conn.execute("ALTER TABLE tls_fingerprint_minutes DROP COLUMN connections")
        conn.commit()

    device = device_screen(path, PHONE, length="1 day", now_ms=now)["device"]
    assert (device["app_minutes"], device["app_connections"]) == ({"Chrome": 1}, {})


def test_a_database_from_before_the_device_sites_has_no_services(lab, tmp_path):
    path, now = lab
    intel_db = _intel_db(tmp_path)
    # The fixture's handshakes: .120 reached www.example.com.
    assert [service["name"] for service in device_screen(
        path, PHONE, length="1 day", now_ms=now, intel_db=intel_db
    )["device"]["services"]] == ["Example"]
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("DROP TABLE tls_device_sites")

    assert device_screen(path, PHONE, length="1 day", now_ms=now, intel_db=intel_db)["device"]["services"] == []


def test_an_ipv6_address_has_no_device_page(lab):
    path, now = lab

    for address in (ROUTER_V6, "fe80:0:0:0:bafb:b3ff:fec0:bb28"):
        with pytest.raises(ValueError, match="IPv4"):
            device_screen(path, address, length="1 hour", now_ms=now)


def test_a_short_window_leaves_older_alerts_and_fingerprints_out(lab):
    path, now = lab

    device = device_screen(path, PHONE, length="5 minutes", now_ms=now)["device"]

    assert device["totals"]["snort"]["alerts"] == 1
    assert device["totals"]["suricata"]["alerts"] == 0
    assert device["fingerprints"] == []


def test_the_api_gives_the_device_page_and_refuses_an_address_that_is_no_device(lab):
    from test_dashboard_api import _get

    path, _ = lab
    app = create_app(db_path=path, ids_sources={}, token=None, rule_intelligence=None, web_dist=None)

    status, _, body = _get(app, "/device", token=None, address=PHONE, length="7 days")
    assert status == 200
    assert json.loads(body)["device"]["address"] == PHONE
    for address in ("8.8.8.8", "224.0.0.22", ROUTER_V6, "phone"):
        status, _, body = _get(app, "/device", token=None, address=address)
        assert status == 400
        assert "lab device" in json.loads(body)["error"]
    status, _, _ = _get(app, "/device", token=None, length="2 days")
    assert status == 400
