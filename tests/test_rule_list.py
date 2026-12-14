from __future__ import annotations

import asyncio
import json
import os
import sqlite3
from contextlib import closing

from dashboard_api import create_app
from ids.build_rule_index import initialize_database
from ids.rule_list import alert_counts, build, builtin_rules, category, classifications, ensure, rule_page
from ids.rules_off import set_rule
from test_dashboard_api import TOKEN, _get, db_path  # noqa: F401 (a fixture)

BUILTIN = '''alert ( gid:112; sid:1; msg:"(arp_spoof) unicast ARP request"; )
alert ( gid:116; sid:414; msg:"(ipv4) IPv4 packet to broadcast dest address"; )
'''
SURICATA_CLASSES = """# Suricata's
config classification: not-suspicious,Not Suspicious Traffic,3
config classification: bad-unknown,Potentially Bad Traffic, 2
config classification: trojan-activity,A Network Trojan was detected, 1
"""
SNORT_CLASSES = """default_classifications =
{
    { name = 'not-suspicious', priority = 3,
      text = 'Not Suspicious Traffic' },
    { name = 'trojan-activity', priority = 1,
      text = 'A Network Trojan was detected' },
}
"""


def _index(tmp_path):
    path = tmp_path / "ids_rules.db"
    with closing(sqlite3.connect(path)) as conn:
        initialize_database(conn)
        conn.executemany(
            "INSERT INTO rules (engine, gid, sid, rev, protocol, msg, classtype, priority, cve_ids_json, mitre_ids_json, "
            "source_file, source_line) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'x.rules', 1)",
            [
                ("suricata", 1, 2002752, 4, "ip", "ET INFO Reserved Internal IP Traffic", "bad-unknown", None, "[]", "[]"),
                ("suricata", 1, 2018959, 3, "dns", "ET POLICY DNS Query to .onion", "trojan-activity", None, "[]",
                 '["T1071.004"]'),
                ("suricata", 1, 2200121, 1, "pkthdr", "SURICATA Ethertype unknown", None, None, None, None),
                ("snort", 1, 1384, 8, "UDP", "OS-WINDOWS Microsoft Windows UPnP malformed advertisement", "not-suspicious", 2,
                 '["CVE-2001-0876", "CVE-2001-0877"]', "[]"),
                ("snort", 1, 110, 10, "tcp", "MALWARE-BACKDOOR netbus getinfo", "trojan-activity", None, "[]", '["T1219"]'),
            ],
        )
        conn.commit()
    return path


def _rules(tmp_path):
    index, listed = _index(tmp_path), tmp_path / "rule_list.db"
    count = build(
        index, listed,
        classes={"suricata": classifications(SURICATA_CLASSES, "suricata"), "snort": classifications(SNORT_CLASSES, "snort")},
        builtins=builtin_rules(BUILTIN),
    )
    return listed, count


def test_each_engine_s_classtypes_give_the_severity():
    assert classifications(SURICATA_CLASSES, "suricata") == {"not-suspicious": 3, "bad-unknown": 2, "trojan-activity": 1}
    assert classifications(SNORT_CLASSES, "snort") == {"not-suspicious": 3, "trojan-activity": 1}
    assert builtin_rules(BUILTIN)[1] == {
        "engine": "snort", "gid": 116, "sid": 414, "rev": None, "message": "(ipv4) IPv4 packet to broadcast dest address",
        "protocol": "ipv4", "classtype": None, "priority": None, "builtin": 1, "cves": None, "mitre": None,
    }


def test_every_rule_is_listed_on_unless_turned_off(tmp_path):
    listed, count = _rules(tmp_path)
    off = [{"engine": "snort", "gid": 112, "sid": 1}, {"engine": "suricata", "gid": 1, "sid": 2200121}]

    assert count == 7
    page = rule_page(listed, off)
    assert (page["total"], page["rules"], page["off_count"], page["pages"]) == (7, 7, 2, 1)
    by_rule = {(row["engine"], row["gid"], row["sid"]): row for row in page["rows"]}
    # The rule's own priority, else its classtype's, else 3.
    assert {key: row["severity"] for key, row in by_rule.items()} == {
        ("snort", 1, 110): 1, ("snort", 1, 1384): 2, ("snort", 112, 1): 3, ("snort", 116, 414): 3,
        ("suricata", 1, 2002752): 2, ("suricata", 1, 2018959): 1, ("suricata", 1, 2200121): 3,
    }
    assert [key for key, row in by_rule.items() if not row["on"]] == [("snort", 112, 1), ("suricata", 1, 2200121)]
    assert by_rule[("snort", 1, 1384)]["protocol"] == "udp" and by_rule[("snort", 116, 414)]["builtin"]

    def keys(**filters):
        return [(row["engine"], row["gid"], row["sid"]) for row in rule_page(listed, off, **filters)["rows"]]

    assert keys(state="off") == [("snort", 112, 1), ("suricata", 1, 2200121)]
    assert len(keys(state="on")) == 5
    assert keys(engine="suricata", severity=1) == [("suricata", 1, 2018959)]
    assert keys(protocol="ipv4") == [("snort", 116, 414)]
    assert keys(search="upnp") == [("snort", 1, 1384)]
    assert keys(search="116:414") == [("snort", 116, 414)]
    assert keys(search="2002752") == [("suricata", 1, 2002752)]
    assert keys(search="100%") == []
    # Each list says what the other filters leave.
    severe = rule_page(listed, off, severity=1)
    assert {item["name"]: item["count"] for item in severe["protocols"]} == {"dns": 1, "tcp": 1}
    assert severe["severities"] == [{"severity": 1, "count": 2}, {"severity": 2, "count": 2}, {"severity": 3, "count": 3}]
    # Categories from the names, and what the rules name.
    assert {row["category"] for row in page["rows"]} == {
        "BUILT-IN", "ET INFO", "ET POLICY", "SURICATA", "OS-WINDOWS", "MALWARE-BACKDOOR",
    }
    assert by_rule[("snort", 1, 1384)]["cves"] == ["CVE-2001-0876", "CVE-2001-0877"]
    assert keys(category="ET POLICY") == [("suricata", 1, 2018959)]
    assert keys(classtype="trojan-activity") == [("snort", 1, 110), ("suricata", 1, 2018959)]
    assert keys(linked="cve") == [("snort", 1, 1384)]
    assert keys(linked="mitre") == [("snort", 1, 110), ("suricata", 1, 2018959)]
    assert keys(search="cve-2001-0877") == [("snort", 1, 1384)]
    assert keys(search="T1071") == [("suricata", 1, 2018959)]  # its sub-technique too
    assert keys(search="T1071.004") == [("suricata", 1, 2018959)]
    # The alerts each rule raised: only those, or the most first.
    raised = {("snort", 112, 1): 5, ("suricata", 1, 2002752): 40}
    assert keys(fired="yes", alerts=raised) == [("snort", 112, 1), ("suricata", 1, 2002752)]
    assert len(keys(fired="no", alerts=raised)) == 5
    assert keys(sort="alerts", alerts=raised)[:3] == [("suricata", 1, 2002752), ("snort", 112, 1), ("snort", 1, 110)]
    counted = rule_page(listed, off, alerts=raised, fired="yes")
    assert [row["alerts"] for row in counted["rows"]] == [5, 40]
    assert (counted["fired_counts"], counted["linked_counts"]) == ({"yes": 2, "no": 5}, {"cve": 0, "mitre": 0})
    assert {item["name"]: item["count"] for item in rule_page(listed, off, classtype="trojan-activity")["categories"]} == {
        "ET POLICY": 1, "MALWARE-BACKDOOR": 1,
    }
    # Pages, the last one when past it.
    paged = rule_page(listed, off, page=9, page_size=3)
    assert (paged["page"], paged["pages"], len(paged["rows"])) == (3, 3, 1)


def test_a_rule_s_category_is_the_start_of_its_name():
    assert category("suricata", "ET MALWARE Win32/Foo CnC") == "ET MALWARE"
    assert category("suricata", "GPL SCAN nmap") == "GPL SCAN"
    assert category("suricata", "File magic") == "FILE"
    assert category("snort", "MALWARE-CNC Win.Trojan") == "MALWARE-CNC"
    assert category("snort", "(arp_spoof) unicast ARP request", builtin=True) == "BUILT-IN"
    assert category("snort", None) is None


def test_the_alerts_each_rule_raised_are_counted(db_path):  # noqa: F811
    counts = alert_counts(db_path)
    with closing(sqlite3.connect(db_path)) as conn:
        stored = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    assert counts and sum(counts.values()) == stored
    assert all(isinstance(key[1], int) and isinstance(key[2], int) for key in counts)
    assert alert_counts("/nowhere/missing.db") == {}


def test_the_list_is_made_again_when_the_index_is_newer(tmp_path):
    index, listed = _index(tmp_path), tmp_path / "rule_list.db"
    (tmp_path / "classification.config").write_text(SURICATA_CLASSES)
    config = {"suricata": tmp_path / "suricata.yaml"}

    assert ensure(index, listed, config)
    assert rule_page(listed, [])["total"] == 5
    with closing(sqlite3.connect(index)) as conn:
        conn.execute("DELETE FROM rules WHERE sid = 110")
        conn.commit()
    os.utime(index, (listed.stat().st_mtime + 10,) * 2)
    assert ensure(index, listed, config)
    assert rule_page(listed, [])["total"] == 4
    assert not ensure(tmp_path / "missing.db", tmp_path / "none.db", config)
    # And when it was made with other columns.
    with closing(sqlite3.connect(listed)) as conn:
        conn.execute("PRAGMA user_version = 1")
    assert ensure(index, listed, config)
    assert rule_page(listed, [])["rows"][0]["category"] == "OS-WINDOWS"


def test_the_list_is_made_as_the_dashboard_starts(db_path, tmp_path):
    (tmp_path / "classification.config").write_text(SURICATA_CLASSES)
    listed = tmp_path / "rule_list.db"
    app = create_app(
        db_path=db_path, ids_sources={"suricata": {"config_file": str(tmp_path / "suricata.yaml")}}, token=TOKEN,
        rule_intelligence=None, web_dist=None, engines=("suricata",),
        rule_index=_index(tmp_path), rule_list=listed,
    )
    assert not listed.exists()

    asyncio.run(_started(app))
    app.state.rule_list_thread.join(30)

    assert rule_page(listed, [])["total"] == 5
    # Without a rule index there's nothing to make.
    bare = create_app(db_path=db_path, ids_sources={}, token=TOKEN, web_dist=None)
    asyncio.run(_started(bare))
    assert not hasattr(bare.state, "rule_list_thread")


async def _started(app):
    async with app.router.lifespan_context(app):
        pass


def test_the_rules_page_lists_rules_and_their_state(db_path, tmp_path):
    listed_off = tmp_path / "rules_off.json"
    set_rule(listed_off, "suricata", 1, 2002752, True, now_ms=1)
    (tmp_path / "classification.config").write_text(SURICATA_CLASSES)
    app = create_app(
        db_path=db_path, ids_sources={"suricata": {"config_file": str(tmp_path / "suricata.yaml")}}, token=TOKEN,
        rule_intelligence=None, web_dist=None, engines=("suricata",), rules_off_file=listed_off,
        rule_index=_index(tmp_path), rule_list=tmp_path / "rule_list.db",
    )

    code, _, body = _get(app, "/rules", state="off")
    page = json.loads(body)
    assert code == 200 and page["enabled"] and page["can_turn_off"]
    assert [(row["sid"], row["on"], row["severity"]) for row in page["rows"]] == [(2002752, False, 2)]
    # Only this machine's engines.
    assert json.loads(_get(app, "/rules")[2])["rules"] == 3
    assert _get(app, "/rules", engine="snort")[0] == 400
    assert _get(app, "/rules", state="maybe")[0] == 400
    assert _get(app, "/rules", page_size="5000")[0] == 400
    assert _get(app, "/rules", fired="maybe")[0] == 400
    assert _get(app, "/rules", linked="url")[0] == 400
    assert _get(app, "/rules", sort="name")[0] == 400
    found = json.loads(_get(app, "/rules", category="ET INFO", sort="alerts", fired="no", linked="")[2])
    assert [row["sid"] for row in found["rows"]] == [2002752]
    assert json.loads(_get(create_app(db_path=db_path, ids_sources={}, token=TOKEN, web_dist=None), "/rules")[2]) == {
        "enabled": False, "rows": [],
    }
