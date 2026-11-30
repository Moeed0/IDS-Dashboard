from __future__ import annotations

import json
import sqlite3

from ids.db import insert_alert_batch
from ids.dns_names import answers, looked_up, lookups, names_by_dns, prune, record_answers
from ids.live_normalizer import normalize_suricata
from ids.tls_fingerprints import Intel
from live_dual_collector import PendingBatch, handle_line
from test_tls_fingerprints import _database, _intel_db


def _answer(client="192.168.50.143", name="www.youtube.com", time="2026-11-30T13:18:10.000000+0500", **dns):
    return {
        "timestamp": time, "event_type": "dns", "src_ip": "192.168.50.1", "src_port": 53,
        "dest_ip": client, "dest_port": 53848, "proto": "UDP",
        "dns": {
            "version": 3, "type": "response", "rcode": "NOERROR",
            "queries": [{"rrname": name, "rrtype": "A"}],
            "answers": [
                {"rrname": name, "rrtype": "CNAME", "rdata": "youtube-ui.l.google.com"},
                {"rrname": "youtube-ui.l.google.com", "rrtype": "A", "rdata": "142.250.181.14"},
                {"rrname": "youtube-ui.l.google.com", "rrtype": "A", "rdata": "142.250.181.46"},
            ],
            **dns,
        },
    }


def test_a_dns_answer_gives_the_name_the_device_asked_for_each_address():
    # The name asked for, not the CNAME's: that is the site the device wanted.
    assert answers(_answer()) == [
        {"client": "192.168.50.143", "address": "142.250.181.14", "name": "www.youtube.com", "time_ms": 1796026690000},
        {"client": "192.168.50.143", "address": "142.250.181.46", "name": "www.youtube.com", "time_ms": 1796026690000},
    ]
    # A request, a reverse lookup, an answer without addresses, other events: nothing.
    assert answers({**_answer(), "dns": {**_answer()["dns"], "type": "request"}}) == []
    assert answers(_answer(name="11.50.168.192.in-addr.arpa")) == []
    assert answers(_answer(answers=[])) == []
    assert answers({"event_type": "tls"}) == []
    # Suricata's older format, the addresses grouped.
    grouped = _answer()
    grouped["dns"].pop("answers")
    grouped["dns"]["grouped"] = {"A": ["142.250.181.14"], "CNAME": ["youtube-ui.l.google.com"]}
    assert [item["address"] for item in answers(grouped)] == ["142.250.181.14"]


def test_an_alert_is_named_by_the_lookup_its_device_made(tmp_path):
    path = _database(tmp_path)
    conn = sqlite3.connect(path)
    record_answers(conn, answers(_answer()))
    record_answers(conn, answers(_answer(time="2026-11-30T13:20:00.000000+0500")))
    record_answers(conn, answers(_answer(client="192.168.50.165", name="i.ytimg.com")))
    conn.commit()
    looked = lookups(conn, ["142.250.181.14", "192.168.50.143"])
    counts = conn.execute("SELECT client, name, answers FROM dns_answers WHERE address = '142.250.181.14' ORDER BY client").fetchall()
    conn.close()
    intel = Intel(_intel_db(tmp_path))
    moment = 1796026690000 + 60_000

    assert counts == [("192.168.50.143", "www.youtube.com", 2), ("192.168.50.165", "i.ytimg.com", 1)]
    # Each device by its own lookup, the server either way round.
    named = names_by_dns(("142.250.181.14", "192.168.50.143"), looked, moment, intel)
    assert named == {
        "fingerprint": None, "program": None, "site": "www.youtube.com", "service": "YouTube",
        "server": "142.250.181.14", "by_dns": {"client": "192.168.50.143", "time_ms": 1796026800000},  # its last lookup
    }
    assert names_by_dns(("192.168.50.165", "142.250.181.14"), looked, moment, intel)["site"] == "i.ytimg.com"
    # Another device's lookup doesn't name it, nor one a day before.
    assert names_by_dns(("142.250.181.14", "192.168.50.102"), looked, moment, intel) is None
    assert looked_up(looked, "192.168.50.143", "142.250.181.14", moment + 2 * 86400 * 1000) is None
    assert looked_up(looked, "192.168.50.143", "142.250.181.14", moment - 3600 * 1000) is None


def test_the_collector_stores_dns_answers_and_the_alert_list_says_where_names_came_from(monkeypatch, tmp_path):
    from ids.config import get_settings
    from ids.dashboard_data import alert_detail, alerts
    from live_dual_collector import flush_pending

    monkeypatch.setenv("IDS_DB_FILE", str(_database(tmp_path)))
    monkeypatch.setenv("IDS_STATE_FILE", str(tmp_path / "state.json"))
    settings = get_settings()
    pending = PendingBatch()
    handle_line("suricata", json.dumps(_answer()), 1, 100, pending)
    assert len(pending.dns) == 2 and pending.rows == []
    flush_pending(settings, pending, {"suricata": type("Tailer", (), {"acknowledge": lambda *_: None})()})
    assert pending.dns == []

    # An alert with no TLS details on the connection to the looked-up address.
    alert = {
        "timestamp": "2026-11-30T13:18:40.000000+0500", "event_type": "alert", "src_ip": "192.168.50.143",
        "src_port": 50000, "dest_ip": "142.250.181.46", "dest_port": 443, "proto": "TCP",
        "alert": {"gid": 1, "signature_id": 2210041, "rev": 1, "signature": "SURICATA STREAM RST recv but no session"},
    }
    conn = sqlite3.connect(settings.db_file)
    insert_alert_batch(conn, [normalize_suricata(alert)], tmp_path / "uid-mark")
    conn.commit()
    conn.close()
    intel_db = _intel_db(tmp_path)

    row = alerts(settings.db_file, engines=("suricata",), intel_db=intel_db)["rows"][0]
    assert (row["names"], row["names_source"]) == ("YouTube", "DNS")
    detail = alert_detail(settings.db_file, row["id"], rule_intelligence=None, engines=("suricata",), intel_db=intel_db)
    assert detail["connection"]["source"] == "DNS"
    assert detail["connection"]["by_dns"]["client"] == "192.168.50.143"

    # Kept a day longer than the oldest alert.
    conn = sqlite3.connect(settings.db_file)
    conn.execute("UPDATE alerts SET event_ts_utc = event_ts_utc + 3 * 86400 * 1000")
    assert prune(conn) == 2
    conn.close()
