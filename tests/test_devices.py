from __future__ import annotations

import json
import sqlite3

import pytest

from dashboard_api import create_app
from ids.db import connect_database
from ids.device_names import set_name
from ids.devices import chart_step_ms, device_screen, is_device
from ids.schema import ensure_schema
from ids.tls_fingerprints import fingerprint_list, handshake, record_handshakes
from test_tls_fingerprints import _events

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
    written out in full) and addresses that are no device, an hour before
    the fingerprints' newest handshake."""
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


def test_only_lab_addresses_are_devices():
    assert is_device("192.168.50.165")
    assert is_device("fe80:0000:0000:0000:bafb:b3ff:fec0:bb28")
    for address in ("224.0.0.22", "192.168.50.255", "255.255.255.255", "ff02::c", "8.8.8.8", "0.0.0.0", "", None, "x"):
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
    # The router's two spellings are one device; the internet, multicast and
    # broadcast addresses are none.
    assert set(listed) == {PHONE, "192.168.50.1", ROUTER_V6, "192.168.50.121", "192.168.50.143"}
    assert listed[PHONE]["alerts"] == 6
    assert listed[PHONE]["name"] == {"name": "Phone", "kind": "given"}
    assert listed[ROUTER_V6]["alerts"] == 1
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
    assert device["peers"][0] == {"address": "128.14.7.214", "alerts": 3}
    assert {"address": "192.168.50.1", "alerts": 1} in device["peers"]
    assert device["apps"] == [
        {"name": "Facebook", "alerts": 1}, {"name": "IGMP", "alerts": 1}, {"name": "NTP", "alerts": 1},
    ]
    chart = device["chart"]
    assert chart["step_ms"] == 30 * 60_000
    assert sum(chart["alerts"]["snort"]) == 3 and sum(chart["alerts"]["suricata"]) == 3
    assert len(chart["alerts"]["snort"]) == len(chart["alerts"]["suricata"]) <= 50
    # Its fingerprints only, used in the window.
    assert device["fingerprints"] and {row["device"] for row in device["fingerprints"]} == {PHONE}


def test_an_ipv6_device_is_found_however_its_alerts_spell_it(lab):
    path, now = lab

    device = device_screen(path, "fe80:0:0:0:bafb:b3ff:fec0:bb28", length="1 hour", now_ms=now)["device"]

    assert device["address"] == ROUTER_V6
    assert device["name"] == {"name": "Router", "kind": "given"}
    assert device["totals"]["suricata"] == {"alerts": 1, "from": 1, "to": 0}
    assert device["peers"] == [{"address": "ff02::c", "alerts": 1}]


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
    for address in ("8.8.8.8", "224.0.0.22", "phone"):
        status, _, body = _get(app, "/device", token=None, address=address)
        assert status == 400
        assert "lab device" in json.loads(body)["error"]
    status, _, _ = _get(app, "/device", token=None, length="2 days")
    assert status == 400
