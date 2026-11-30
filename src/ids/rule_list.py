"""Every rule both engines load, for the dashboard's Rules page: on, or
turned off from the dashboard (ids/rules_off.py).

The rules come from the rule index (ids/build_rule_index.py: Snort's and
Suricata's rule files), and Snort's built-in rules (its decoders' and
inspectors' own, such as 116:414 or 112:1, which no rule file holds) from
``snort --dump-builtin-rules``. Each has its severity as the engine gives
it: the rule's own ``priority``, else its classtype's priority in the
engine's classification list (Suricata's classification.config, Snort's
snort_defaults.lua), else 3; 1 is the highest, as on the alerts.

The list is kept in its own database beside the index (``rule_list.db``),
made again whenever the index is newer (``ensure``), so the index and what
it gives the combined JSON stay as they are.
"""

from __future__ import annotations

import os
import re
import shutil
import sqlite3
import subprocess
import threading
from collections.abc import Iterable, Mapping
from contextlib import closing
from pathlib import Path
from typing import Any

TABLES = (
    """
    CREATE TABLE rules (
        engine TEXT NOT NULL,
        gid INTEGER NOT NULL,
        sid INTEGER NOT NULL,
        rev INTEGER,
        message TEXT,
        protocol TEXT,
        classtype TEXT,
        severity INTEGER NOT NULL,
        builtin INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (engine, gid, sid)
    )
    """,
    "CREATE INDEX idx_rule_list_protocol ON rules(protocol)",
    "CREATE INDEX idx_rule_list_severity ON rules(severity)",
)
DEFAULT_SEVERITY = 3
MAX_PAGE_SIZE = 1000
STATES = ("on", "off")

_SURICATA_CLASS_RE = re.compile(r"^\s*config\s+classification\s*:\s*([^,]+),[^,]*,\s*(\d+)", re.MULTILINE)
_SNORT_CLASS_RE = re.compile(r"name\s*=\s*'([^']+)'\s*,\s*priority\s*=\s*(\d+)")
_BUILTIN_RE = re.compile(r"gid\s*:\s*(\d+)\s*;\s*sid\s*:\s*(\d+)\s*;(?:\s*rev\s*:\s*(\d+)\s*;)?\s*msg\s*:\s*\"(.*?)\"\s*;")
# A built-in rule's message starts with its module: "(ipv4) …", "(arp_spoof) …".
_MODULE_RE = re.compile(r"^\((\w+)\)")
_BUILDING = threading.Lock()


def classifications(text: str, engine: str) -> dict[str, int]:
    """Each classtype's priority in an engine's classification list."""
    pattern = _SNORT_CLASS_RE if engine == "snort" else _SURICATA_CLASS_RE
    return {name.strip(): int(priority) for name, priority in pattern.findall(text)}


def builtin_rules(text: str) -> list[dict[str, Any]]:
    """Snort's built-in rules, from ``snort --dump-builtin-rules``: each
    with the module it belongs to as its protocol."""
    found = []
    for gid, sid, rev, message in _BUILTIN_RE.findall(text):
        module = _MODULE_RE.match(message)
        found.append({
            "engine": "snort", "gid": int(gid), "sid": int(sid), "rev": int(rev) if rev else None,
            "message": message, "protocol": module.group(1) if module else "built-in", "classtype": None,
            "priority": None, "builtin": 1,
        })
    return found


def _read(path: Path | str | None) -> str:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace") if path else ""
    except OSError:
        return ""


def _snort_binary() -> str | None:
    return shutil.which("snort") or next(
        (path for path in ("/usr/local/bin/snort", "/usr/bin/snort") if os.access(path, os.X_OK)), None
    )


def dump_builtin_rules() -> str:
    """What ``snort --dump-builtin-rules`` writes; "" without Snort."""
    binary = _snort_binary()
    if binary is None:
        return ""
    try:
        return subprocess.run(
            [binary, "--dump-builtin-rules"], capture_output=True, text=True, timeout=60,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def build(
    index_db: Path | str,
    list_db: Path | str,
    *,
    classes: Mapping[str, Mapping[str, int]],
    builtins: Iterable[Mapping[str, Any]] = (),
) -> int:
    """Makes the rule list from the index and Snort's built-in rules, with
    each rule's severity (``classes``: each engine's classtype
    priorities); how many rules. Written aside and put in place whole."""
    list_db = Path(list_db)
    temporary = list_db.with_name(f".{list_db.name}.building")
    temporary.unlink(missing_ok=True)
    with closing(sqlite3.connect(f"file:{index_db}?mode=ro", uri=True)) as index, closing(
        sqlite3.connect(temporary)
    ) as conn:
        for statement in TABLES:
            conn.execute(statement)
        rows = (
            dict(zip(("engine", "gid", "sid", "rev", "message", "protocol", "classtype", "priority"), row), builtin=0)
            for row in index.execute(
                "SELECT engine, COALESCE(gid, 1), sid, rev, msg, protocol, classtype, priority FROM rules"
            )
        )

        def severity(rule: Mapping[str, Any]) -> int:
            if rule.get("priority"):
                return int(rule["priority"])
            return classes.get(rule["engine"], {}).get(rule.get("classtype") or "", DEFAULT_SEVERITY)

        def listed(rules: Iterable[Mapping[str, Any]]):
            for rule in rules:
                yield (
                    rule["engine"], rule["gid"], rule["sid"], rule["rev"], rule["message"],
                    (rule["protocol"] or "").lower() or None, rule["classtype"], severity(rule), rule["builtin"],
                )

        # A rule in two files (or built in and in a file) is listed once.
        conn.executemany("INSERT OR IGNORE INTO rules VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", listed(rows))
        conn.executemany("INSERT OR IGNORE INTO rules VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", listed(builtins))
        conn.commit()
        count = conn.execute("SELECT COUNT(*) FROM rules").fetchone()[0]
    os.replace(temporary, list_db)
    return count


def ensure(index_db: Path | str, list_db: Path | str, config_files: Mapping[str, Path | str]) -> bool:
    """Makes the rule list again when the index is newer than it (or it is
    missing); whether it can be read. ``config_files``: each engine's
    config file, beside which its classification list is."""
    index_db, list_db = Path(index_db), Path(list_db)
    if not index_db.exists():
        return list_db.exists()
    with _BUILDING:
        if list_db.exists() and list_db.stat().st_mtime >= index_db.stat().st_mtime:
            return True
        classes = {
            "suricata": classifications(
                _read(Path(config_files["suricata"]).parent / "classification.config")
                if config_files.get("suricata") else "", "suricata",
            ),
            "snort": classifications(
                _read(Path(config_files["snort"]).parent / "snort_defaults.lua")
                if config_files.get("snort") else "", "snort",
            ),
        }
        builtins = builtin_rules(dump_builtin_rules()) if config_files.get("snort") else []
        build(index_db, list_db, classes=classes, builtins=builtins)
        return True


def _key(rule: Mapping[str, Any]) -> tuple[str, int, int]:
    return (str(rule.get("engine")), int(rule.get("gid") or 0), int(rule.get("sid") or 0))


def rule_page(
    list_db: Path | str,
    off: Iterable[Mapping[str, Any]],
    *,
    engines: Iterable[str] = ("snort", "suricata"),
    engine: str | None = None,
    protocol: str | None = None,
    severity: int | None = None,
    state: str | None = None,
    search: str | None = None,
    page: int = 1,
    page_size: int = 100,
) -> dict[str, Any]:
    """One page of the rules the filters choose, by engine, GID and SID:
    each with ``on`` (not turned off from the dashboard, ``off`` its list).
    ``search`` matches the message (any case), or a SID or "gid:sid".
    ``protocols`` and ``severities`` are what the other filters leave, with
    how many rules each, for the filters' lists; ``off_count`` how many of
    the engines' rules are turned off."""
    off_keys = sorted({_key(rule) for rule in off})
    shown_engines = [name for name in engines if not engine or name == engine]
    where = [f"engine IN ({', '.join('?' for _ in shown_engines)})"] if shown_engines else ["0"]
    parameters: list[Any] = list(shown_engines)
    text = " ".join(str(search or "").split())
    if text:
        numbers = re.fullmatch(r"(?:(\d+):)?(\d+)(?::\d+)?", text)
        if numbers:
            gid, sid = numbers.groups()
            where.append("(sid = ?" + (" AND gid = ?)" if gid else " OR message LIKE ? ESCAPE '\\')"))
            parameters += [int(sid), int(gid)] if gid else [int(sid), _like(text)]
        else:
            where.append("message LIKE ? ESCAPE '\\'")
            parameters.append(_like(text))
    if state in STATES:
        if off_keys:
            listed = " OR ".join("(engine = ? AND gid = ? AND sid = ?)" for _ in off_keys)
            where.append(f"({listed})" if state == "off" else f"NOT ({listed})")
            parameters += [value for key in off_keys for value in key]
        elif state == "off":
            where.append("0")
    page_size = min(max(1, int(page_size)), MAX_PAGE_SIZE)
    with closing(sqlite3.connect(f"file:{list_db}?mode=ro", uri=True)) as conn:
        def chosen(*leave_out: str) -> tuple[str, list[Any]]:
            extra, values = [], []
            if protocol and "protocol" not in leave_out:
                extra.append("protocol = ?")
                values.append(protocol.lower())
            if severity and "severity" not in leave_out:
                extra.append("severity = ?")
                values.append(int(severity))
            return " AND ".join(where + extra), parameters + values

        condition, values = chosen()
        total = conn.execute(f"SELECT COUNT(*) FROM rules WHERE {condition}", values).fetchone()[0]
        pages = max(1, -(-total // page_size))
        page = min(max(1, int(page)), pages)
        rows = conn.execute(
            f"SELECT engine, gid, sid, rev, message, protocol, classtype, severity, builtin FROM rules "
            f"WHERE {condition} ORDER BY engine, gid, sid LIMIT ? OFFSET ?",
            values + [page_size, (page - 1) * page_size],
        ).fetchall()
        condition, values = chosen("protocol")
        protocols = conn.execute(
            f"SELECT protocol, COUNT(*) FROM rules WHERE {condition} AND protocol IS NOT NULL "
            "GROUP BY protocol ORDER BY COUNT(*) DESC, protocol",
            values,
        ).fetchall()
        condition, values = chosen("severity")
        severities = conn.execute(
            f"SELECT severity, COUNT(*) FROM rules WHERE {condition} GROUP BY severity ORDER BY severity", values,
        ).fetchall()
        everything = conn.execute(
            f"SELECT COUNT(*) FROM rules WHERE engine IN ({', '.join('?' for _ in engines)})", list(engines),
        ).fetchone()[0]
    off_set = set(off_keys)
    return {
        "total": total,
        "page": page,
        "pages": pages,
        "page_size": page_size,
        "rules": everything,
        "off_count": sum(1 for key in off_keys if key[0] in engines),
        "protocols": [{"name": name, "count": count} for name, count in protocols],
        "severities": [{"severity": value, "count": count} for value, count in severities],
        "rows": [
            {
                "engine": row[0], "gid": row[1], "sid": row[2], "rev": row[3], "message": row[4],
                "protocol": row[5], "classtype": row[6], "severity": row[7], "builtin": bool(row[8]),
                "on": (row[0], row[1], row[2]) not in off_set,
            }
            for row in rows
        ],
    }


def _like(text: str) -> str:
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
