from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from ids.rules_off import apply_changes, listing, rules, set_rule

APPLIER = Path(__file__).resolve().parents[1] / "deploy" / "rules-off" / "ids-rules-off.py"


def _applier():
    spec = importlib.util.spec_from_file_location("ids_rules_off", APPLIER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_dashboard_ticks_and_unticks_rules(tmp_path):
    path = tmp_path / ".runtime" / "rules_off.json"
    assert rules(path) == []

    set_rule(path, "suricata", "1", "2002752", True, message="ET INFO Reserved Internal IP Traffic", now_ms=5)
    set_rule(path, "snort", 129, 14, True, message="(stream_tcp) TCP timestamp is missing", now_ms=6)
    # Ticked again: once, as first ticked.
    set_rule(path, "snort", 129, 14, True, message="(stream_tcp) TCP timestamp is missing", now_ms=7)
    assert [(rule["engine"], rule["rule"], rule["added_ms"]) for rule in rules(path)] == [
        ("suricata", "1:2002752", 5), ("snort", "129:14", 6),
    ]
    set_rule(path, "suricata", 1, 2002752, False, now_ms=8)
    assert [rule["rule"] for rule in rules(path)] == ["129:14"]
    assert not list(path.parent.glob(".*.saving"))

    # Several at once; one wrong change saves none.
    apply_changes(path, [
        {"engine": "snort", "gid": 116, "sid": 444, "off": True, "message": "(ipv4) IPv4 option set"},
        {"engine": "snort", "gid": 129, "sid": 14, "off": False},
    ], now_ms=10)
    assert [rule["rule"] for rule in rules(path)] == ["116:444"]
    with pytest.raises(ValueError):
        apply_changes(path, [{"engine": "snort", "gid": 116, "sid": 444, "off": False}, {"engine": "zeek"}], now_ms=11)
    assert [rule["rule"] for rule in rules(path)] == ["116:444"]
    with pytest.raises(ValueError):
        apply_changes(path, [], now_ms=11)

    for engine, gid, sid in (("zeek", 1, 2), ("snort", "x", 2), ("snort", 1, 0), ("snort", 1, 2**32)):
        with pytest.raises(ValueError):
            set_rule(path, engine, gid, sid, True, now_ms=9)

    # Before root's ids-rules-off ran, nothing applied; then its status.
    assert listing(path, tmp_path / "none.json")["applied"] is None
    status = tmp_path / "status.json"
    status.write_text(json.dumps({"applied_ms": 10, "rules": [], "engines": {"snort": "reloaded"}}))
    assert listing(path, status)["applied"]["engines"] == {"snort": "reloaded"}


def test_root_s_applier_reads_the_list_only_as_rules(tmp_path):
    applier = _applier()
    path = tmp_path / "rules_off.json"
    set_rule(path, "suricata", 1, 2002752, True, message="ET INFO", now_ms=1)
    set_rule(path, "snort", 129, 14, True, now_ms=2)
    assert applier.rules_in(path) == [("snort", 129, 14), ("suricata", 1, 2002752)]

    for bad in ('{"rules": [{"engine": "snort", "gid": 1, "sid": "2; x"}]}', '{"rules": {}}', "[]", "not json",
                '{"rules": [{"engine": "snort", "gid": true, "sid": 2}]}'):
        path.write_text(bad)
        with pytest.raises(ValueError):
            applier.rules_in(path)


def test_root_s_applier_writes_each_engine_s_suppressions(tmp_path):
    applier = _applier()
    original = "# Suricata's threshold file\nsuppress gen_id 1, sig_id 2, track by_src, ip 10.0.0.1\n\n"
    with_rules = applier.suricata_text(original, [(1, 2002752), (1, 2030387)])
    assert with_rules == (
        "# Suricata's threshold file\nsuppress gen_id 1, sig_id 2, track by_src, ip 10.0.0.1\n\n"
        f"{applier.BEGIN}\nsuppress gen_id 1, sig_id 2002752\nsuppress gen_id 1, sig_id 2030387\n{applier.END}\n"
    )
    # Changed, and taken out again: the file as it was.
    assert applier.suricata_text(with_rules, [(1, 2030387)]).count("suppress gen_id 1, sig_id 2") == 2
    assert applier.suricata_text(with_rules, []) == original.rstrip("\n") + "\n"
    assert applier.snort_text([(129, 14)]) == (
        "-- Written by ids-rules-off: the rules turned off from the dashboard.\n"
        "return {\n    { gid = 129, sid = 14 },\n}\n"
    )
    target = tmp_path / "suppress_dashboard.lua"
    assert applier.write(target, "a\n") is True
    assert applier.write(target, "a\n") is False


def test_root_s_applier_reads_snort_s_reload_messages():
    applier = _applier()
    started = "** caught reload-config signal\nReload started. [signal]\n.. reloading configuration\n"
    assert applier.reload_outcome(started) is None
    assert applier.reload_outcome(started + "Reload ended. [signal]\n") == "reloaded"
    assert applier.reload_outcome(started + "== reload failed - bad config\n").startswith("error")
    assert applier.reload_outcome("Reload in progress [signal], attempting command: [signal]").startswith("error")


def test_root_s_applier_reads_suricata_s_reload_messages():
    applier = _applier()
    ours = [
        "Notice: detect: rule reload starting\n",
        "Info: detect: tenant id 0:  3 rule files processed. 69589 rules successfully loaded\n",
        "Info: threshold-config: tenant id 0: Threshold config parsed: 6 rule(s) found\n",
    ]
    assert applier.suricata_reload_outcome(ours, 6) is None
    assert applier.suricata_reload_outcome([*ours, "Notice: detect: rule reload complete\n"], 6) == "reloaded"
    assert applier.suricata_reload_outcome([*ours, "Notice: detect: rule reload complete\n"], 5) == (
        "error: Suricata read 6 rule(s) found"
    )
    # A reload under way when the signal came (begun before the log read
    # from): its end isn't the signal's reload.
    earlier = [
        "Info: threshold-config: tenant id 0: Threshold config parsed: 2 rule(s) found\n",
        "Notice: detect: rule reload complete\n",
    ]
    assert applier.suricata_reload_outcome(earlier, 2) is None
    assert applier.suricata_reload_outcome([*earlier, *ours, "Notice: detect: rule reload complete\n"], 6) == "reloaded"


def test_root_s_applier_reloads_an_engine_again_that_didn_t_take_the_list(tmp_path, monkeypatch):
    applier = _applier()
    path = tmp_path / "rules_off.json"
    set_rule(path, "snort", 1, 65062, True, now_ms=1)
    set_rule(path, "suricata", 1, 2210020, True, now_ms=2)
    monkeypatch.setattr(applier, "SURICATA_THRESHOLDS", tmp_path / "suricata" / "threshold.config")
    monkeypatch.setattr(applier, "SNORT_FILE", tmp_path / "snort" / "suppress_dashboard.lua")
    (tmp_path / "suricata").mkdir()
    (tmp_path / "snort").mkdir()
    reloads = []
    monkeypatch.setattr(applier, "reload_suricata", lambda count: reloads.append("suricata") or "reloaded")
    monkeypatch.setattr(applier, "reload_snort", lambda: reloads.append("snort") or "reloaded")

    assert applier.apply_list(path)["engines"] == {"suricata": "reloaded", "snort": "reloaded"}
    assert reloads == ["suricata", "snort"]
    # The same list: no engine is reloaded, unless it didn't take the list
    # the last time.
    reloads.clear()
    assert applier.apply_list(path, {"engines": {"suricata": "reloaded", "snort": "reloaded"}})["engines"] == {
        "suricata": "unchanged", "snort": "unchanged",
    }
    assert reloads == []
    late = {"engines": {"suricata": "error: Suricata didn't finish reloading its rules within 30 minutes",
                        "snort": "unchanged"}}
    assert applier.apply_list(path, late)["engines"] == {"suricata": "reloaded", "snort": "unchanged"}
    assert reloads == ["suricata"]


def test_root_s_applier_applies_a_list_saved_while_it_ran(tmp_path, monkeypatch, capsys):
    # The dashboard saves the list again while the first one is applied
    # (systemd doesn't start the service again then): it is applied next.
    applier = _applier()
    path, status = tmp_path / "rules_off.json", tmp_path / "status" / "status.json"
    set_rule(path, "snort", 112, 1, True, now_ms=1)
    applied = []

    def apply_list(listed, previous=None):
        applied.append(applier.rules_in(listed))
        if len(applied) == 1:
            set_rule(path, "snort", 112, 1, False, now_ms=2)
        return {"applied_ms": len(applied), "engines": {"snort": "reloaded"}}

    monkeypatch.setattr(applier, "apply_list", apply_list)
    monkeypatch.setattr(applier.sys, "argv", ["ids-rules-off", str(path), str(status)])
    assert applier.main() == 0
    assert applied == [[("snort", 112, 1)], []]
    assert json.loads(status.read_text())["applied_ms"] == 2
