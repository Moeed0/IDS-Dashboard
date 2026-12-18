#!/usr/bin/env python3

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping

from ids.alert_intelligence import (
    build_alert_intelligence_context,
)
from ids.dns_header_words import dns_header_words
from ids.pattern_words import read_content, read_pcre


PROJECT_ROOT = Path(__file__).resolve().parents[2]

NVD_DIR = (
    PROJECT_ROOT
    / "data/lab/intelligence/nvd/cves"
)

CISA_FILE = (
    PROJECT_ROOT
    / "data/lab/intelligence/cisa"
    / "known_exploited_vulnerabilities.json"
)

EPSS_DIR = (
    PROJECT_ROOT
    / "data/lab/intelligence/epss"
)

CIRCL_DIR = (
    PROJECT_ROOT
    / "data/lab/intelligence/circl"
)

ENRICHED_ALERTS_FILE = (
    PROJECT_ROOT
    / "data/lab/enriched/all_alerts_enriched.json"
)

NVD_API = (
    "https://services.nvd.nist.gov/rest/json/cves/2.0"
)

EPSS_API = (
    "https://api.first.org/data/v1/epss"
)

CIRCL_API = (
    "https://vulnerability.circl.lu/api/vulnerability"
)

CVE_RE = re.compile(
    r"\bCVE-\d{4}-\d{4,7}\b",
    re.IGNORECASE,
)

MITRE_RE = re.compile(
    r"\bT\d{4}(?:\.\d{3})?\b",
    re.IGNORECASE,
)

CACHE_MAX_AGE_SECONDS = 24 * 60 * 60


def _now_iso() -> str:
    return datetime.now(
        timezone.utc
    ).isoformat()


def _read_json(
    path: Path,
) -> Any:

    with path.open(
        "r",
        encoding="utf-8",
    ) as handle:
        return json.load(handle)


def _write_json(
    path: Path,
    value: Any,
) -> None:

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    temporary = path.with_suffix(
        path.suffix + ".tmp"
    )

    with temporary.open(
        "w",
        encoding="utf-8",
    ) as handle:
        json.dump(
            value,
            handle,
            indent=2,
            ensure_ascii=False,
        )
        handle.write("\n")

    temporary.replace(path)


def _cache_is_fresh(
    path: Path,
    max_age_seconds: int = CACHE_MAX_AGE_SECONDS,
) -> bool:

    if not path.exists():
        return False

    age = (
        time.time()
        - path.stat().st_mtime
    )

    return age < max_age_seconds


def _load_project_env() -> None:

    env_file = (
        PROJECT_ROOT
        / ".env"
    )

    if not env_file.exists():
        return

    for raw_line in env_file.read_text(
        encoding="utf-8"
    ).splitlines():

        line = raw_line.strip()

        if not line:
            continue

        if line.startswith("#"):
            continue

        if "=" not in line:
            continue

        key, value = line.split(
            "=",
            1,
        )

        key = key.strip()

        if not key:
            continue

        value = value.strip()

        if (
            len(value) >= 2
            and value[0] == value[-1]
            and value[0] in {
                '"',
                "'",
            }
        ):
            value = value[1:-1]

        os.environ.setdefault(
            key,
            value,
        )


def _get_nvd_api_key() -> str | None:

    _load_project_env()

    value = os.environ.get(
        "NVD_API_KEY"
    )

    if value:
        return value.strip()

    return None


def _request_json(
    url: str,
    headers: dict[str, str] | None = None,
    timeout: int = 20,
) -> Any:

    request_headers = {
        "User-Agent": (
            "Real-Time-Network-IDS-Dashboard/"
            "extended-alert-intelligence"
        ),
        "Accept": "application/json",
    }

    if headers:
        request_headers.update(
            headers
        )

    request = urllib.request.Request(
        url,
        headers=request_headers,
        method="GET",
    )

    with urllib.request.urlopen(
        request,
        timeout=timeout,
    ) as response:

        raw = response.read()

    return json.loads(
        raw.decode("utf-8")
    )


def _recursive_ids(
    value: Any,
    pattern: re.Pattern[str],
) -> list[str]:

    found: set[str] = set()

    def walk(item: Any) -> None:

        if isinstance(item, str):

            for match in pattern.findall(
                item
            ):
                found.add(
                    match.upper()
                )

            return

        if isinstance(item, dict):

            for child in item.values():
                walk(child)

            return

        if isinstance(item, list):

            for child in item:
                walk(child)

    walk(value)

    return sorted(found)


def _json_list(
    value: Any,
) -> list[Any]:

    if value is None:
        return []

    if isinstance(
        value,
        list,
    ):
        return value

    if isinstance(
        value,
        str,
    ):

        try:

            parsed = json.loads(
                value
            )

            if isinstance(
                parsed,
                list,
            ):
                return parsed

            if parsed:
                return [parsed]

        except json.JSONDecodeError:
            return [
                value
            ]

    return [
        value
    ]


def _load_cached_nvd(
    cve_id: str,
) -> dict[str, Any] | None:

    path = (
        NVD_DIR
        / f"{cve_id.upper()}.json"
    )

    if not path.exists():
        return None

    try:
        value = _read_json(path)
    except (
        OSError,
        json.JSONDecodeError,
    ):
        return None

    if not isinstance(
        value,
        dict,
    ):
        return None

    return value


def _fetch_nvd(
    cve_id: str,
    force: bool = False,
) -> dict[str, Any] | None:

    cache = _load_cached_nvd(
        cve_id
    )

    path = (
        NVD_DIR
        / f"{cve_id.upper()}.json"
    )

    if (
        cache is not None
        and not force
    ):
        return cache

    api_key = _get_nvd_api_key()

    if not api_key:
        return cache

    query = urllib.parse.urlencode(
        {
            "cveId": cve_id.upper(),
            "resultsPerPage": "20",
        }
    )

    try:

        data = _request_json(
            f"{NVD_API}?{query}",
            headers={
                "apiKey": api_key,
            },
        )

    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
        json.JSONDecodeError,
    ):

        return cache

    _write_json(
        path,
        data,
    )

    return data


def _extract_nvd_item(
    data: dict[str, Any] | None,
) -> dict[str, Any] | None:

    if not data:
        return None

    vulnerabilities = data.get(
        "vulnerabilities"
    )

    if isinstance(
        vulnerabilities,
        list,
    ):

        if vulnerabilities:

            item = vulnerabilities[0]

            if isinstance(
                item,
                dict,
            ):
                return item

        return None

    if "cve" in data:
        return data

    return None


def _extract_cvss(
    cve: dict[str, Any],
) -> dict[str, Any] | None:

    metrics = cve.get(
        "metrics"
    )

    if not isinstance(
        metrics,
        dict,
    ):
        return None

    ordered_versions = [
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ]

    for version_key in ordered_versions:

        entries = metrics.get(
            version_key
        )

        if not isinstance(
            entries,
            list,
        ):
            continue

        for entry in entries:

            if not isinstance(
                entry,
                dict,
            ):
                continue

            cvss_data = entry.get(
                "cvssData"
            )

            if not isinstance(
                cvss_data,
                dict,
            ):
                continue

            return {
                "version": cvss_data.get(
                    "version"
                ),
                "base_score": cvss_data.get(
                    "baseScore"
                ),
                "base_severity": (
                    cvss_data.get(
                        "baseSeverity"
                    )
                    or entry.get(
                        "baseSeverity"
                    )
                ),
                "vector": cvss_data.get(
                    "vectorString"
                ),
                "source": entry.get(
                    "source"
                ),
                "type": entry.get(
                    "type"
                ),
            }

    return None


def _extract_nvd_summary(
    data: dict[str, Any] | None,
) -> dict[str, Any]:

    item = _extract_nvd_item(
        data
    )

    if not item:
        return {}

    cve = item.get(
        "cve",
        {}
    )

    if not isinstance(
        cve,
        dict,
    ):
        return {}

    descriptions = cve.get(
        "descriptions",
        []
    )

    description = ""

    if isinstance(
        descriptions,
        list,
    ):

        for entry in descriptions:

            if not isinstance(
                entry,
                dict,
            ):
                continue

            if entry.get(
                "lang"
            ) == "en":

                description = str(
                    entry.get(
                        "value",
                        ""
                    )
                )

                break

    weaknesses: list[str] = []

    for weakness in cve.get(
        "weaknesses",
        [],
    ):

        if not isinstance(
            weakness,
            dict,
        ):
            continue

        for desc in weakness.get(
            "description",
            [],
        ):

            if not isinstance(
                desc,
                dict,
            ):
                continue

            value = desc.get(
                "value"
            )

            if value:
                weaknesses.append(
                    str(value)
                )

    references: list[dict[str, Any]] = []

    for reference in cve.get(
        "references",
        [],
    ):

        if not isinstance(
            reference,
            dict,
        ):
            continue

        url = reference.get(
            "url"
        )

        if not url:
            continue

        references.append(
            {
                "url": url,
                "source": reference.get(
                    "source"
                ),
                "tags": reference.get(
                    "tags",
                    [],
                ),
            }
        )

    return {
        "id": cve.get(
            "id"
        ),
        "description": description,
        "published": cve.get(
            "published"
        ),
        "last_modified": cve.get(
            "lastModified"
        ),
        "vulnerability_status": cve.get(
            "vulnStatus"
        ),
        "cvss": _extract_cvss(
            cve
        ),
        "cwe": sorted(
            set(
                weaknesses
            )
        ),
        "references": references,
        "configurations": cve.get(
            "configurations",
            [],
        ),
    }


@lru_cache(maxsize=1)
def _load_kev_catalog() -> dict[str, Any]:

    if not CISA_FILE.exists():
        return {}

    try:
        data = _read_json(
            CISA_FILE
        )
    except (
        OSError,
        json.JSONDecodeError,
    ):
        return {}

    entries = data.get(
        "vulnerabilities",
        []
    )

    result: dict[str, Any] = {}

    if not isinstance(
        entries,
        list,
    ):
        return result

    for entry in entries:

        if not isinstance(
            entry,
            dict,
        ):
            continue

        cve = entry.get(
            "cveID"
        )

        if cve:
            result[str(cve).upper()] = entry

    return result


def _get_kev(
    cve_id: str,
) -> dict[str, Any] | None:

    return _load_kev_catalog().get(
        cve_id.upper()
    )


def _fetch_epss(
    cves: list[str],
    force: bool = False,
) -> dict[str, Any]:

    result: dict[str, Any] = {}

    missing: list[str] = []

    EPSS_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    for cve in cves:

        path = (
            EPSS_DIR
            / f"{cve.upper()}.json"
        )

        if (
            not force
            and _cache_is_fresh(path)
        ):

            try:
                value = _read_json(
                    path
                )
            except (
                OSError,
                json.JSONDecodeError,
            ):
                value = None

            if isinstance(
                value,
                dict,
            ):
                result[cve.upper()] = value
                continue

        missing.append(
            cve.upper()
        )

    if not missing:
        return result

    query = urllib.parse.urlencode(
        {
            "cve": ",".join(
                missing
            )
        }
    )

    try:

        response = _request_json(
            f"{EPSS_API}?{query}"
        )

        rows = response.get(
            "data",
            []
        )

    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
        json.JSONDecodeError,
    ):

        rows = []

    if isinstance(
        rows,
        list,
    ):

        for row in rows:

            if not isinstance(
                row,
                dict,
            ):
                continue

            cve = row.get(
                "cve"
            )

            if not cve:
                continue

            cve = str(
                cve
            ).upper()

            payload = {
                "retrieved_at": _now_iso(),
                "source": EPSS_API,
                "data": row,
            }

            path = (
                EPSS_DIR
                / f"{cve}.json"
            )

            _write_json(
                path,
                payload,
            )

            result[cve] = payload

    return result


def _fetch_circl(
    cve_id: str,
    force: bool = False,
) -> dict[str, Any] | None:

    CIRCL_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    path = (
        CIRCL_DIR
        / f"{cve_id.upper()}.json"
    )

    if (
        not force
        and _cache_is_fresh(path)
    ):

        try:
            cached = _read_json(
                path
            )

            if isinstance(
                cached,
                dict,
            ):
                return cached

        except (
            OSError,
            json.JSONDecodeError,
        ):
            pass

    quoted_id = urllib.parse.quote(
        cve_id.upper(),
        safe="",
    )

    url = (
        f"{CIRCL_API}/{quoted_id}"
        "?with_meta=true"
        "&with_linked=true"
        "&with_sightings=true"
    )

    try:

        data = _request_json(
            url
        )

    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
        json.JSONDecodeError,
    ):

        if path.exists():

            try:
                return _read_json(
                    path
                )
            except (
                OSError,
                json.JSONDecodeError,
            ):
                return None

        return None

    payload = {
        "retrieved_at": _now_iso(),
        "source": CIRCL_API,
        "data": data,
    }

    _write_json(
        path,
        payload,
    )

    return payload


def _collect_urls(
    value: Any,
) -> list[str]:

    urls: set[str] = set()

    def walk(item: Any) -> None:

        if isinstance(
            item,
            str,
        ):

            if item.startswith(
                "http://"
            ) or item.startswith(
                "https://"
            ):
                urls.add(item)

            return

        if isinstance(
            item,
            dict,
        ):

            for child in item.values():
                walk(child)

            return

        if isinstance(
            item,
            list,
        ):

            for child in item:
                walk(child)

    walk(value)

    return sorted(
        urls
    )


def _extract_circl_summary(
    payload: dict[str, Any] | None,
) -> dict[str, Any]:

    if not payload:
        return {}

    data = payload.get(
        "data",
        payload,
    )

    if not isinstance(
        data,
        dict,
    ):
        return {}

    summary = {
        "urls": _collect_urls(
            data
        ),
        "sighting_types": [],
        "sighting_sources": [],
    }

    sighting_types: set[str] = set()
    sighting_sources: set[str] = set()

    def walk(item: Any) -> None:

        if isinstance(
            item,
            dict,
        ):

            item_type = item.get(
                "type"
            )

            if (
                isinstance(
                    item_type,
                    str,
                )
                and item_type
            ):
                sighting_types.add(
                    item_type
                )

            source = item.get(
                "source"
            )

            if (
                isinstance(
                    source,
                    str,
                )
                and source
            ):
                sighting_sources.add(
                    source
                )

            for child in item.values():
                walk(child)

            return

        if isinstance(
            item,
            list,
        ):

            for child in item:
                walk(child)

    walk(data)

    summary[
        "sighting_types"
    ] = sorted(
        sighting_types
    )

    summary[
        "sighting_sources"
    ] = sorted(
        sighting_sources
    )

    return summary


@lru_cache(maxsize=1)
def _load_project_enriched() -> list[dict[str, Any]]:

    if not ENRICHED_ALERTS_FILE.exists():
        return []

    try:
        data = _read_json(
            ENRICHED_ALERTS_FILE
        )
    except (
        OSError,
        json.JSONDecodeError,
    ):
        return []

    if not isinstance(
        data,
        list,
    ):
        return []

    return [
        item
        for item in data
        if isinstance(
            item,
            dict,
        )
    ]


def _find_project_mitre_details(
    technique_id: str,
) -> list[dict[str, Any]]:

    matches: list[dict[str, Any]] = []

    for record in _load_project_enriched():

        external = record.get(
            "external_enrichment",
            {},
        )

        if not isinstance(
            external,
            dict,
        ):
            continue

        identifiers = external.get(
            "identifiers",
            {},
        )

        if not isinstance(
            identifiers,
            dict,
        ):
            continue

        techniques = identifiers.get(
            "mitre_technique_ids",
            [],
        )

        if technique_id.upper() not in {
            str(value).upper()
            for value in _json_list(
                techniques
            )
        }:
            continue

        mitre = external.get(
            "mitre_attack",
            {},
        )

        if not isinstance(
            mitre,
            dict,
        ):
            continue

        enrichment = mitre.get(
            "enrichment",
            [],
        )

        if not isinstance(
            enrichment,
            list,
        ):
            continue

        for entry in enrichment:

            if not isinstance(
                entry,
                dict,
            ):
                continue

            entry_text = json.dumps(
                entry
            ).upper()

            if technique_id.upper() in entry_text:
                matches.append(
                    entry
                )

    deduped: list[dict[str, Any]] = []
    seen: set[str] = set()

    for entry in matches:

        key = json.dumps(
            entry,
            sort_keys=True,
            default=str,
        )

        if key in seen:
            continue

        seen.add(key)
        deduped.append(entry)

    return deduped


def _highest_cvss(
    vulnerabilities: dict[str, Any],
) -> dict[str, Any] | None:
    """Return the highest CVSS score, preferring v3.x/v4 over v2.

    CVSS v2 scores are systematically higher than v3 scores for the same
    flaw, so v2 is used only when no CVE has a newer score.
    """
    by_basis: dict[str, dict[str, Any]] = {}
    for cve, info in sorted(vulnerabilities.items()):
        nvd = info.get("nvd") if isinstance(info, dict) else None
        cvss = nvd.get("cvss") if isinstance(nvd, dict) else None
        if not isinstance(cvss, dict):
            continue
        try:
            score = float(cvss.get("base_score"))
        except (TypeError, ValueError):
            continue
        version = str(cvss.get("version") or "")
        basis = "cvss_v2" if version.startswith("2") else "cvss_v3_or_later"
        current = by_basis.get(basis)
        if current is None or score > current["base_score"]:
            by_basis[basis] = {
                "cve": cve,
                "base_score": score,
                "version": version or None,
                "basis": basis,
            }
    return by_basis.get("cvss_v3_or_later") or by_basis.get("cvss_v2")


def _cvss_basis_note(cvss_version: str | None) -> str:
    if cvss_version and str(cvss_version).startswith("2"):
        return (
            f" (CVSS v{cvss_version}; no CVSS v3 score is available, and v2 "
            "scores tend to run higher)"
        )
    return f" (CVSS v{cvss_version})" if cvss_version else ""


def _priority_guidance(
    cvss_score: float | None,
    epss_score: float | None,
    known_exploited: bool,
    cvss_version: str | None = None,
) -> dict[str, str]:

    if known_exploited:

        return {
            "label": "High attention",
            "reason": (
                "At least one CVE associated with "
                "this rule is listed in the CISA Known "
                "Exploited Vulnerabilities catalog."
            ),
        }

    if (
        cvss_score is not None
        and cvss_score >= 9.0
    ):

        return {
            "label": "Critical vulnerability context",
            "reason": (
                "The highest associated CVE has a "
                "CVSS base score of 9.0 or higher"
                + _cvss_basis_note(cvss_version) + "."
            ),
        }

    if (
        epss_score is not None
        and epss_score >= 0.50
    ):

        return {
            "label": "Elevated attention",
            "reason": (
                "The highest associated EPSS score "
                "is 0.50 or higher."
            ),
        }

    if (
        cvss_score is not None
        and cvss_score >= 7.0
    ):

        return {
            "label": "Elevated attention",
            "reason": (
                "The highest associated CVE has a "
                "CVSS base score of 7.0 or higher"
                + _cvss_basis_note(cvss_version) + "."
            ),
        }

    return {
        "label": "Contextual",
        "reason": (
            "No high-priority vulnerability or active "
            "exploitation signal was found in the "
            "available enrichment."
        ),
    }


_REFERENCE_CVE_RE = re.compile(
    r"cve,\s*(\d{4}-\d{4,7})",
    re.IGNORECASE,
)

_QUOTED_CONTENT_RE = re.compile(
    r'"((?:[^"\\]|\\.)*)"'
)


def _rule_reference_cves(
    rule: Any,
) -> list[str]:
    """Normalise Snort-style 'cve,YYYY-NNNN' rule references to CVE IDs."""
    if not isinstance(rule, dict):
        return []

    found: set[str] = set()

    for reference in _json_list(rule.get("references_json")):
        match = _REFERENCE_CVE_RE.fullmatch(str(reference).strip())

        if match:
            found.add(f"CVE-{match.group(1)}")

    return sorted(found)


def _content_patterns(
    rule: dict[str, Any],
) -> list[str]:
    """Return the literal content patterns a rule searches for."""
    patterns: list[str] = []

    for item in _json_list(rule.get("content_matches_json")):
        text = str(item).strip()
        quoted = _QUOTED_CONTENT_RE.match(text)
        pattern = (quoted.group(1) if quoted else text).strip()

        if pattern and pattern not in patterns:
            patterns.append(pattern)

    return patterns


# Sticky buffers / content modifiers (Snort 3 and Suricata spellings).
_RULE_BUFFER_LABELS = {
    "http_header": "HTTP headers",
    "http.header": "HTTP headers",
    "http_raw_header": "raw HTTP headers",
    "http.header.raw": "raw HTTP headers",
    "http_uri": "HTTP URI",
    "http.uri": "HTTP URI",
    "http_raw_uri": "raw HTTP URI",
    "http.uri.raw": "raw HTTP URI",
    "http_method": "HTTP method",
    "http.method": "HTTP method",
    "http_cookie": "HTTP cookie",
    "http.cookie": "HTTP cookie",
    "http_user_agent": "HTTP User-Agent",
    "http.user_agent": "HTTP User-Agent",
    "http_client_body": "HTTP request body",
    "http.request_body": "HTTP request body",
    "http_stat_code": "HTTP status code",
    "http.stat_code": "HTTP status code",
    "file_data": "file data",
    "file.data": "file data",
    "pkt_data": "packet payload",
    "dns.query": "DNS query",
    "dns_query": "DNS query",
    "tls.sni": "TLS SNI",
    "tls_sni": "TLS SNI",
    "http.host": "HTTP Host header",
    "http_host": "HTTP Host header",
    "http.header_names": "HTTP header names",
    "http.content_type": "HTTP Content-Type header",
    "http.content_len": "HTTP Content-Length header",
    "http.response_body": "HTTP response body",
    "http_raw_body": "raw HTTP body",
    "http.request_line": "HTTP request line",
    "http.response_line": "HTTP response line",
    "http.request_header": "HTTP request header",
    "http.response_header": "HTTP response header",
    "http.start": "HTTP request line and headers",
    "http.connection": "HTTP Connection header",
    "http.accept": "HTTP Accept header",
    "http.accept_enc": "HTTP Accept-Encoding header",
    "http.accept_lang": "HTTP Accept-Language header",
    "http.referer": "HTTP Referer header",
    "http.server": "HTTP Server header",
    "http.location": "HTTP Location header",
    "http.protocol": "HTTP protocol",
    "http_raw_cookie": "raw HTTP cookie",
    "tls.cert_subject": "TLS certificate subject",
    "tls.cert_issuer": "TLS certificate issuer",
    "tls.cert_serial": "TLS certificate serial number",
    "tls.cert_fingerprint": "TLS certificate fingerprint",
    "tls.certs": "TLS certificates",
    "tls.random": "TLS random value",
    "ja3_hash": "JA3 hash",
    "ja3.hash": "JA3 hash",
    "ja3s.hash": "JA3S hash",
    "ja4.hash": "JA4 fingerprint",
    "quic.sni": "QUIC SNI",
    "base64_data": "base64-decoded data",
    "dce_stub_data": "DCE/RPC stub data",
    "dcerpc.stub_data": "DCE/RPC stub data",
    "sip_header": "SIP headers",
    "sip_body": "SIP body",
    "raw_data": "raw data",
    "tcp.hdr": "TCP header",
    # Missing until 18 Dec 2026: a content after one of these was described
    # as in whatever buffer came before it.
    "http.host.raw": "raw HTTP Host header",
    "http_content_type": "HTTP Content-Type header",
    "http_version": "HTTP version",
    "http_stat_msg": "HTTP status message",
    "http_param": "HTTP parameter",
    "http2_frame_header": "HTTP/2 frame header",
    "http2_frame_data": "HTTP/2 frame data",
    "tls_cert_subject": "TLS certificate subject",
    "tls_cert_issuer": "TLS certificate issuer",
    "tls_cert_serial": "TLS certificate serial number",
    "ja3.string": "JA3 string",
    "ssh.software": "SSH software version",
    "ssh_software": "SSH software version",
    "ssh.proto": "SSH protocol version",
    "ssh_proto": "SSH protocol version",
    "file.magic": "file type",
    "modbus_data": "Modbus data",
    "ipv4.hdr": "IPv4 header",
    "ipv6.hdr": "IPv6 header",
    "udp.hdr": "UDP header",
    "icmpv4.hdr": "ICMP header",
    "icmpv6.hdr": "ICMPv6 header",
}

# What a transform does to the buffer before the checks after it see it
# (Suricata): "the DNS query (with a dot put before it) ends with .evil.com".
_TRANSFORM_WORDS = {
    "dotprefix": "with a dot put before it",
    "to_lowercase": "lowercased",
    "to_uppercase": "uppercased",
    "header_lowercase": "with its header names lowercased",
    "url_decode": "URL-decoded",
    "strip_whitespace": "with its spaces taken out",
    "compress_whitespace": "with each run of spaces made one",
    "strip_pseudo_headers": "without HTTP/2 pseudo-headers",
    "to_md5": "as its MD5 hash",
    "to_sha1": "as its SHA-1 hash",
    "to_sha256": "as its SHA-256 hash",
    "from_base64": "base64-decoded",
    "pcrexform": "cut down by a regular expression",
    "xor": "XOR-decoded",
}
# The parts of a URI Snort 3's http_uri / http_raw_uri can be given.
_URI_PARTS = {"scheme", "host", "port", "path", "query", "fragment"}

# An option's value runs to the first ";" not in quotes or escaped ("\;", as
# in some Snort references' URLs).
_RULE_OPTION_RE = re.compile(
    r'\s*([A-Za-z_][\w.-]*)\s*(?::\s*((?:"(?:[^"\\]|\\.)*"|\\.|[^;\\])*))?;'
)

# ICMP message types; 128 and above exist only in ICMPv6.
_ICMP_TYPE_NAMES = {
    0: "Echo Reply", 3: "Destination Unreachable", 4: "Source Quench",
    5: "Redirect", 8: "Echo Request", 9: "Router Advertisement",
    10: "Router Solicitation", 11: "Time Exceeded", 12: "Parameter Problem",
    13: "Timestamp Request", 14: "Timestamp Reply",
    17: "Address Mask Request", 18: "Address Mask Reply",
    128: "Echo Request", 129: "Echo Reply",
    130: "Multicast Listener Query", 131: "Multicast Listener Report",
    132: "Multicast Listener Done", 133: "Router Solicitation",
    134: "Router Advertisement", 135: "Neighbor Solicitation",
    136: "Neighbor Advertisement", 137: "Redirect",
    143: "Multicast Listener Report v2",
}
_ICMP_CODE_NAMES = {
    3: {
        0: "Network Unreachable", 1: "Host Unreachable",
        2: "Protocol Unreachable", 3: "Port Unreachable",
        4: "Fragmentation Needed", 9: "Network Administratively Prohibited",
        10: "Host Administratively Prohibited",
        13: "Communication Administratively Prohibited",
    },
    11: {0: "TTL Exceeded in Transit", 1: "Fragment Reassembly Time Exceeded"},
}
# Suricata rules that fire on an event its own engine raises, not on content.
_ENGINE_EVENT_SOURCES = {
    "stream-event": "TCP stream engine",
    "decode-event": "packet decoder",
    "app-layer-event": "application-layer parser",
}
# IP protocol numbers (IANA) the rules test with ip_proto.
_IP_PROTOCOL_NAMES = {
    0: "IPv6 Hop-by-Hop", 1: "ICMP", 2: "IGMP", 4: "IP-in-IP", 6: "TCP",
    17: "UDP", 41: "IPv6", 43: "IPv6 Routing", 44: "IPv6 Fragment",
    47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 59: "IPv6 No Next Header",
    60: "IPv6 Destination Options", 88: "EIGRP", 89: "OSPF", 103: "PIM",
    112: "VRRP", 115: "L2TP", 132: "SCTP",
}
_TCP_FLAG_NAMES = {
    "F": "FIN", "S": "SYN", "R": "RST", "P": "PSH", "A": "ACK", "U": "URG",
    "C": "CWR", "E": "ECE", "1": "CWR", "2": "ECE", "0": "no flag",
}
_FRAG_BIT_NAMES = {"M": "More Fragments", "D": "Don't Fragment", "R": "the reserved bit"}
_IP_OPTION_NAMES = {
    "rr": "Record Route", "eol": "End of List", "nop": "No Operation",
    "ts": "Timestamp", "sec": "Security", "esec": "Extended Security",
    "lsrr": "Loose Source Routing", "lsrre": "Loose Source Routing",
    "ssrr": "Strict Source Routing", "satid": "Stream Identifier",
    "any": "any option",
}
# Options that compare one number, and what the number is.
_NUMBER_CHECKS = {
    "dsize": ("the payload size is", " bytes"),
    "ttl": ("the IP time-to-live (TTL) is", ""),
    "window": ("the TCP window size is", ""),
    "ack": ("the TCP acknowledgment number is", ""),
    "seq": ("the TCP sequence number is", ""),
    "id": ("the IP identification field is", ""),
    "icmp_id": ("the ICMP identifier is", ""),
    "icmp_seq": ("the ICMP sequence number is", ""),
    "urilen": ("the URI is", " bytes long"),
    "fragoffset": ("the IP fragment offset is", ""),
    "tos": ("the IP type of service is", ""),
    "http2.window": ("the HTTP/2 window size is", ""),
    "snmp.version": ("the SNMP version is", ""),
    "http_num_headers": ("the number of HTTP headers is", ""),
    "filesize": ("the file's size is", " bytes"),
}
# Options that say which value a protocol's field has, and the field.
_FIELD_CHECKS = {
    "dcerpc.opnum": "the DCE/RPC operation number",
    "dce_opnum": "the DCE/RPC operation number",
    "http2.frametype": "the HTTP/2 frame type",
    "http2.errorcode": "the HTTP/2 error code",
    "sip_method": "the SIP method",
    "sip_stat_code": "the SIP status code",
    "modbus_func": "the Modbus function",
    "iec104_asdu_func": "the IEC 60870-5-104 message type",
    "file_type": "the file type",
    "ftpdata_command": "the FTP command its data connection is for",
}
# Suricata's checksum checks ("ipv4-csum:invalid") and the header each is in.
_CHECKSUM_HEADERS = {
    "ipv4-csum": "IPv4", "tcpv4-csum": "TCP", "udpv4-csum": "UDP", "icmpv4-csum": "ICMP",
    "tcpv6-csum": "TCP", "udpv6-csum": "UDP", "icmpv6-csum": "ICMPv6",
}
_TLS_VERSIONS = {"1.0": "TLS 1.0", "1.1": "TLS 1.1", "1.2": "TLS 1.2", "1.3": "TLS 1.3", "ssl3": "SSL 3.0"}
_SSL_VERSIONS = {
    "sslv2": "SSL 2.0", "sslv3": "SSL 3.0", "tls1.0": "TLS 1.0", "tls1.1": "TLS 1.1",
    "tls1.2": "TLS 1.2", "tls1.3": "TLS 1.3",
}
# What an xbits mark is kept on ("track ip_src").
_XBITS_TRACKED = {
    "ip_src": "the source address", "ip_dst": "the destination address", "ip_pair": "this pair of addresses",
}
_DETECTION_TRACKED = {
    "by_src": " for the same source address", "by_dst": " for the same destination address",
    "by_both": " for the same pair of addresses", "by_flow": " in the same connection",
}
# The options a rule's description words by name in _option_words.
_WORDED_BY_NAME = frozenset({
    "tls.version", "ssl_version", "app-layer-protocol", "flowbits", "xbits", "flowint",
    "detection_filter", "dcerpc.iface", "dce_iface", "tls.fingerprint", "filemagic", "fileext",
    "filename", "filemd5", "filesha1", "filesha256", "asn1", "dnp3_ind", "http_header_test",
    "cvs", "ftpbounce",
    *_FIELD_CHECKS, *_CHECKSUM_HEADERS,
})
# Options that are no check of the traffic: what the rule is, and what it
# does when it matches (sets a flowbit, stores the file), or a value it
# reads for a later check (byte_extract).
_NOT_CHECKS = frozenset({
    "msg", "sid", "rev", "gid", "classtype", "reference", "metadata", "priority", "target",
    "rem", "fast_pattern", "rawbytes", "tag", "noalert", "filestore", "threshold", "requires",
    "prefilter", "bypass", "tls.store", "byte_extract", "byte_math", "base64_decode",
    "ber_data", "ber_skip", "replace", "stream_reassemble", "nocase",
})
_HEX_BLOCK_RE = re.compile(r"\|([0-9A-Fa-f\s]+)\|")
# "alert ip SRC SPORT -> DST DPORT (": Snort 3 service rules have no header.
_RULE_HEADER_RE = re.compile(
    r"^\s*\w+\s+\S+\s+(\S+)\s+(\S+)\s+(?:->|<>)\s+(\S+)\s+(\S+)\s*\("
)


def _port_range(value: str) -> str:
    """Word a rule's port range: "1024:" is 1024 or higher."""
    low, colon, high = value.partition(":")
    if not colon:
        return value
    if low and high:
        return f"{low} to {high}"
    return f"{low} or higher" if low else f"{high} or lower"


def _compared(value: str, unit: str = "") -> str:
    """A rule's number test in words: "<5" is less than 5, "5<>10" between
    5 and 10, "!0" not 0."""
    value = value.strip().split(",")[0].strip()
    for separator in ("<>", "<=>"):
        low, found, high = value.partition(separator)
        if found and low.strip() and high.strip():
            return f"between {low.strip()} and {high.strip()}{unit}"
    for sign, words in (("<=", "at most"), (">=", "at least"), ("!=", "not"),
                        ("<", "less than"), (">", "more than"), ("!", "not"), ("=", "")):
        if value.startswith(sign):
            number = value[len(sign):].strip()
            return f"{words} {number}{unit}".strip()
    return f"{value}{unit}"


def _named_list(letters: str, names: Mapping[str, str], last: str = "and") -> str:
    return _named_list_words(
        [names.get(letter, letter) for letter in letters if letter.strip()], last
    )


def _bits_check(value: str, names: Mapping[str, str], what: str) -> str:
    """flags / fragbits in words: "S,12" is exactly SYN, ignoring CWR and ECE;
    "+" adds "and maybe others", "*" any of them, "!" none of them."""
    bits, _, ignored = value.partition(",")
    bits = bits.strip()
    modifier = ""
    for sign in "+*!":
        if sign in bits:
            modifier = sign
            bits = bits.replace(sign, "")
    listed = _named_list(bits, names)
    if modifier == "+":
        text = f"the {what} include {listed}"
    elif modifier == "*":
        text = f"the {what} include {_named_list(bits, names, 'or')}"
    elif modifier == "!":
        text = f"the {what} are not {listed}"
    elif bits == "0":
        text = f"no {what} are set"
    else:
        text = f"the {what} are exactly {listed}"
    if ignored.strip():
        text += f" (ignoring {_named_list(ignored.strip(), names)})"
    return text


def _ip_protocols(values: list[str]) -> str:
    """ip_proto tests in words, each number with its protocol's name."""
    def named(value: str) -> str:
        number = value.lstrip("!<>=").strip()
        name = _IP_PROTOCOL_NAMES.get(int(number)) if number.isdigit() else None
        return f"{number} ({name})" if name else number

    negated = [value for value in values if value.startswith("!")]
    others = [value for value in values if not value.startswith("!")]
    parts = []
    if negated:
        parts.append("the IP protocol is not " + _named_list_words([named(v) for v in negated], "or"))
    for value in others:
        number = named(value)
        if value.startswith("<"):
            parts.append(f"the IP protocol number is less than {number}")
        elif value.startswith(">"):
            parts.append(f"the IP protocol number is more than {number}")
        else:
            parts.append(f"the IP protocol is {number}")
    return "; ".join(parts)


def _named_list_words(items: list[str], last: str = "and") -> str:
    if len(items) < 2:
        return "".join(items)
    return ", ".join(items[:-1]) + f" {last} " + items[-1]


def _stream_size(value: str) -> str:
    """stream_size:server,>,100: bytes one side has sent so far."""
    parts = [part.strip() for part in value.split(",")]
    # Snort 3 writes the test first and the side last: "<16000,to_client".
    if len(parts) == 2:
        side = {"to_client": "server", "to_server": "client"}.get(parts[1], parts[1])
        test = re.match(r"\s*(<=|>=|!=|<|>|=)?\s*(\d+)", parts[0])
        if test:
            parts = [side, test.group(1) or "=", test.group(2)]
    if len(parts) != 3:
        return f"the stream size test {value} holds"
    side, operator, number = parts
    who = {
        "server": "the server has sent",
        "client": "the client has sent",
        "both": "each side has sent",
        "either": "either side has sent",
    }.get(side, f"{side} has sent")
    return f"{who} {_compared(operator + number)} bytes so far"


def _header_literal_checks(rule_text: str) -> list[str]:
    """Addresses and ports the rule header names literally (not "any" or a
    $VARIABLE, whose value depends on the sensor's configuration)."""
    header = _RULE_HEADER_RE.match(rule_text)
    if not header:
        return []
    checks = []
    for value, label in zip(
        header.groups(),
        ("source address", "source port", "destination address", "destination port"),
    ):
        if value == "any" or "$" in value:
            continue
        negated = value.startswith("!")
        items = [item for item in value.lstrip("!").strip("[]").split(",") if item]
        # "[1024:,!5060]": 1024 or higher, but not 5060.
        excluded = [item.lstrip("!") for item in items if item.startswith("!")]
        items = [item for item in items if not item.startswith("!")]
        if "port" in label:
            items = [_port_range(item) for item in items]
            excluded = [_port_range(item) for item in excluded]
        text = ""
        if items:
            several = len(items) > 1 or any("/" in item for item in items)
            verb = ("is not" if negated else "is") + (" in" if several else "")
            text = f"the {label} {verb} {', '.join(items)}"
        if excluded:
            words = _named_list_words(excluded, "or")
            text = f"{text}, but not {words}" if text else f"the {label} is not {words}"
        checks.append(text)
    return checks


def _decode_rule_content(value: str) -> str:
    """Render |hex| blocks as text when every decoded byte is printable."""
    def replace(match: re.Match[str]) -> str:
        hex_digits = "".join(match.group(1).split())
        try:
            data = bytes.fromhex(hex_digits)
        except ValueError:
            return match.group(0)
        if data and all(32 <= byte < 127 for byte in data):
            return data.decode("ascii")
        return match.group(0)

    return _HEX_BLOCK_RE.sub(replace, value)


# Where a content must be: its first N bytes, from byte N, N bytes after the
# previous match, within N bytes of it.
_POSITIONS = ("depth", "offset", "distance", "within")
# How many checks the sentence lists before "further condition(s)".
_LISTED_CONDITIONS = 8
_BYTE_OPERATORS = {
    "<": "less than", ">": "more than", "=": "equal to", "<=": "at most", ">=": "at least",
}
_TLS_STATES = {
    "client_hello": "Client Hello", "server_hello": "Server Hello",
    "client_keyx": "client key exchange", "server_keyx": "server key exchange", "unknown": "an unknown message",
}


def _number(value: str) -> str:
    """A rule's number, or a value it read earlier (byte_extract's name)."""
    value = value.strip()
    return value if re.fullmatch(r"-?(?:\d+|0x[0-9a-fA-F]+)", value) else f"`{value}` (a value the rule read earlier)"


def _bytes(number: str) -> str:
    return f"{_number(number)} byte" + ("" if number.strip() == "1" else "s")


def _after(offset: str) -> str:
    """Where a relative check reads: N bytes after the previous match."""
    offset = offset.strip()
    if offset == "0":
        return "right after the previous match"
    if offset.startswith("-"):
        return f"{_bytes(offset[1:])} before the end of the previous match"
    return f"{_bytes(offset)} after the previous match"


def _position_words(position: Mapping[str, str]) -> str:
    """A content's place in words, as Snort and Suricata search: offset and
    depth from the start of the data, distance and within from the end of
    the previous match ("within 1 byte, 3 bytes after the previous
    match")."""
    words = []
    offset, depth = position.get("offset"), position.get("depth")
    if offset and depth:
        words.append(f"within {_bytes(depth)} from offset {offset}")
    elif depth:
        words.append("as its first byte" if depth.strip() == "1" else f"within its first {_bytes(depth)}")
    elif offset:
        words.append(f"from offset {offset} on")
    distance, within = position.get("distance"), position.get("within")
    if distance and within:
        words.append(f"within {_bytes(within)}, {_after(distance)}")
    elif within:
        words.append(f"within {_bytes(within)} after the previous match")
    elif distance:
        words.append("anywhere after the previous match" if distance.strip() == "0"
                     else f"at least {_bytes(distance)} after the previous match")
    return ", ".join(words)


def _byte_check(name: str, value: str) -> str:
    """byte_test, byte_jump and isdataat in words, from the rule's own
    numbers."""
    parts = [part.strip() for part in value.split(",")]
    relative = "relative" in parts
    if name == "isdataat":
        negated = parts[0].startswith("!")
        number = parts[0].lstrip("!").strip()
        if relative:
            return f"there is {'no ' if negated else ''}data {_after(number)}"
        if not number.isdigit():
            return (f"the inspected data is at most {_bytes(number)} long" if negated
                    else f"there is data at offset {_number(number)}")
        return (f"the inspected data is at most {number} bytes long" if negated
                else f"the inspected data is at least {int(number) + 1} bytes long")
    count = parts[0] if parts else "?"
    plural = count != "1"
    offset = parts[3] if name == "byte_test" and len(parts) > 3 else parts[1] if len(parts) > 1 else "0"
    where = _after(offset) if relative else f"at offset {_number(offset)}"
    read = (f"the {count} bytes" if plural else "the byte") + f" {where}"
    if name == "byte_jump":
        return f"{read}, read as a length, give where the next check starts"
    if len(parts) < 4:
        return f"the byte test {value} holds"
    operator, number = parts[1], parts[2]
    negated = operator.startswith("!")
    operator = operator.lstrip("!").strip() or "="
    read += ", written as text and" if "string" in parts else ","
    read += " read as a number,"
    if operator == "&":
        verb = ("do not have" if plural else "does not have") if negated else ("have" if plural else "has")
        shown = f"{number} (0x{int(number):x})" if number.isdigit() else number
        return f"{read} {verb} the bits of {shown} set"
    if operator == "^":
        return f"{read} XOR {number} is {'zero' if negated else 'not zero'}"
    verb = ("are" if plural else "is") + (" not" if negated else "")
    return f"{read} {verb} {_BYTE_OPERATORS.get(operator, operator)} {_number(number)}"


def _rule_option(rule_text: Any, wanted: str) -> str:
    """The value of one option in a rule's text ("flow", "service")."""
    text = str(rule_text or "")
    start, end = text.find("("), text.rfind(")")
    if start < 0 or end <= start:
        return ""
    for match in _RULE_OPTION_RE.finditer(text[start + 1:end]):
        if match.group(1).lower() == wanted:
            return (match.group(2) or "").strip()
    return ""


def _rule_conditions(rule_text: Any) -> list[dict[str, Any]]:
    """Return the content/pcre conditions of a rule in evaluation order.

    Each condition records the inspected buffer, the literal pattern and its
    modifiers. Only what the rule text states is returned.
    """
    text = str(rule_text or "")
    start, end = text.find("("), text.rfind(")")
    if start < 0 or end <= start:
        return []

    conditions: list[dict[str, Any]] = []
    buffer = None
    # The transforms the rule put on the buffer (dotprefix, to_lowercase).
    transforms: list[str] = []
    for match in _RULE_OPTION_RE.finditer(text[start + 1:end]):
        name = match.group(1).lower()
        value = (match.group(2) or "").strip()

        if name in _RULE_BUFFER_LABELS:
            # Snort 3 gives some an option: "http_uri:path".
            buffer = _buffer_with_option(name, value) if value else _RULE_BUFFER_LABELS[name]
            transforms = []
            continue

        if name in _TRANSFORM_WORDS:
            transforms.append(_TRANSFORM_WORDS[name])
            continue

        # The buffer's length (Suricata's bsize, Snort 3's bufferlen).
        if name in ("bsize", "bufferlen") and value:
            conditions.append({"type": "size", "buffer": buffer, "value": value})
            if transforms:
                conditions[-1]["transforms"] = list(transforms)
            continue

        if name in ("content", "pcre"):
            negated = value.startswith("!")
            quoted = _QUOTED_CONTENT_RE.search(value)
            pattern = quoted.group(1) if quoted else value.lstrip("!")
            modifiers = {
                part.strip().lower()
                for part in value[quoted.end():].split(",")
            } if quoted else set()
            condition: dict[str, Any] = {
                "type": name,
                "buffer": buffer,
                "pattern": pattern,
                "negated": negated,
                "nocase": "nocase" in modifiers,
            }
            if name == "content":
                decoded = _decode_rule_content(pattern)
                if decoded != pattern:
                    condition["decoded"] = decoded
                # Snort 3 writes a content's place inside it: "depth 2".
                position = {
                    key: number
                    for key, _, number in (part.partition(" ") for part in modifiers)
                    if key in _POSITIONS and number.strip()
                }
                if position:
                    condition["position"] = {key: number.strip() for key, number in position.items()}
            if transforms:
                condition["transforms"] = list(transforms)
            conditions.append(condition)
            continue

        # Suricata and Snort 2 write a content's place after it: "depth:2;".
        if name in _POSITIONS and value and conditions and conditions[-1]["type"] == "content":
            conditions[-1].setdefault("position", {})[name] = value
            continue

        if name in ("startswith", "endswith") and not value and conditions and conditions[-1]["type"] == "content":
            conditions[-1].setdefault("position", {})[name] = "yes"
            continue

        if name in ("byte_test", "byte_jump", "isdataat") and value:
            conditions.append({"type": name, "value": value, "buffer": buffer})
            continue

        if name == "nocase" and conditions:
            conditions[-1]["nocase"] = True

    return conditions


def _buffer_with_option(name: str, value: str) -> str:
    """A Snort 3 buffer given an option, in words: "http_uri:path" is the
    HTTP URI path, "http_header:field user-agent" the HTTP user-agent
    header, 'http_param:"id"' the HTTP parameter `id`; its plain name for
    an option that names no part (until 18 Dec 2026 a buffer with an
    option was missed, and its contents read as in the buffer before)."""
    label = _RULE_BUFFER_LABELS[name]
    for option in (part.strip() for part in value.split(",")):
        word, _, rest = option.partition(" ")
        if name in ("http_uri", "http_raw_uri") and option in _URI_PARTS:
            return f"{label} {option}"
        if word == "field" and rest.strip():
            return f"{label.removesuffix('headers').rstrip()} {rest.strip()} header"
        if name == "http_param" and option.startswith('"'):
            return f"{label} `{option.strip(chr(34))}`"
    return label


def _listed(value: str, names: Mapping[str, str] | None = None) -> tuple[list[str], list[str]]:
    """A comma list's values ("sslv3,!tls1.0"), in words when ``names`` has
    them: those it must be, and those it must not ("!")."""
    items = [item.strip().strip('"') for item in value.split(",") if item.strip().strip('"')]
    named = [(names or {}).get(item.lstrip("!").lower(), item.lstrip("!")) for item in items]
    return (
        [word for item, word in zip(items, named) if not item.startswith("!")],
        [word for item, word in zip(items, named) if item.startswith("!")],
    )


def _is_one_of(what: str, value: str, names: Mapping[str, str] | None = None) -> str:
    """"the connection's version is SSL 3.0 or TLS 1.0, and not TLS 1.2"."""
    wanted, unwanted = _listed(value, names)
    if not wanted:
        return f"{what} is not {_named_list_words(unwanted, 'or')}"
    text = f"{what} is {_named_list_words(wanted, 'or')}"
    return f"{text}, and not {_named_list_words(unwanted, 'or')}" if unwanted else text


def _marks(name: str, value: str) -> str | None:
    """flowbits / xbits isset and isnotset: what an earlier rule marked (the
    connection, or an address for xbits); None when the rule sets a mark."""
    parts = [part.strip() for part in value.split(",")]
    if parts[0].lower() not in ("isset", "isnotset") or len(parts) < 2 or not parts[1]:
        return None
    marks = [f"`{mark.strip()}`" for mark in re.split(r"[|&]", parts[1]) if mark.strip()]
    listed = _named_list_words(marks, "and" if "&" in parts[1] else "or")
    who = "this connection"
    if name == "xbits":
        track = next((part.split()[-1] for part in parts[2:] if part.startswith("track")), "")
        who = _XBITS_TRACKED.get(track, "this traffic")
    if parts[0].lower() == "isset":
        return f"an earlier rule marked {who} {listed}"
    return f"no earlier rule has marked {who} {listed}"


def _option_words(name: str, value: str) -> str | None:
    """One of the checks ``_WORDED_BY_NAME`` lists in words ("tls.version:1.0"
    is "the TLS version is TLS 1.0"); None for one that is no check of the
    traffic (flowbits:set, flowint's +). Until 18 Dec 2026 these were left
    out, so a rule whose only check was one of them read as checking
    nothing ("ET INFO TLSv1.0 Used in Session")."""
    # A value that must not match starts with "!"; quotes are not part of it.
    negated = value.startswith("!")
    plain = value.lstrip("!").strip().strip('"')
    is_ = "is not" if negated else "is"
    contains = "does not contain" if negated else "contains"
    if name == "tls.version":
        return f"the connection's version {is_} {_TLS_VERSIONS.get(plain.lower(), plain)}"
    if name == "ssl_version":
        return _is_one_of("the connection's version", value, _SSL_VERSIONS)
    if name == "app-layer-protocol":
        protocol = plain.split(",")[0].strip()
        if protocol == "failed":
            return f"Suricata {'could' if negated else 'could not'} tell the connection's protocol"
        return f"the connection's protocol {is_} {protocol}"
    if name in ("flowbits", "xbits"):
        return _marks(name, value)
    if name == "flowint":
        parts = [part.strip() for part in value.split(",")]
        counter = f"the connection's counter `{parts[0]}`"
        if len(parts) >= 2 and parts[1] == "isset":
            return f"{counter} is set"
        if len(parts) >= 2 and parts[1] in ("notset", "isnotset"):
            return f"{counter} is not set"
        if len(parts) >= 3 and parts[1] in ("==", "!=", "<", ">", "<=", ">="):
            return f"{counter} is {_compared(parts[1].replace('==', '=') + parts[2])}"
        return None
    if name == "detection_filter":
        fields = dict(
            part.strip().split(None, 1) for part in value.split(",") if len(part.strip().split(None, 1)) == 2
        )
        count, seconds = fields.get("count", "").strip(), fields.get("seconds", "").strip()
        if not (count and seconds):
            return f"its rate test (`detection_filter:{value}`) is passed"
        return (
            f"the rule has matched more than {count} times"
            f"{_DETECTION_TRACKED.get(fields.get('track', '').strip(), '')}"
            f" within {seconds} second{'' if seconds == '1' else 's'}"
        )
    if name in ("dcerpc.iface", "dce_iface"):
        uuid = re.search(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", value)
        return f"the DCE/RPC interface is {uuid.group(0).lower() if uuid else value}"
    if name in _FIELD_CHECKS:
        return _is_one_of(_FIELD_CHECKS[name], value)
    if name in _CHECKSUM_HEADERS:
        return f"the {_CHECKSUM_HEADERS[name]} checksum is {plain}"
    if name == "tls.fingerprint":
        return f"the TLS certificate's SHA-1 fingerprint {is_} {plain}"
    if name == "filemagic":
        return f'the file\'s type (as libmagic names it) {contains} "{plain}"'
    if name == "fileext":
        return f"the file name {'does not end' if negated else 'ends'} in .{plain}"
    if name == "filename":
        return f'the file name {contains} "{plain}"'
    if name in ("filemd5", "filesha1", "filesha256"):
        algorithm = {"filemd5": "MD5", "filesha1": "SHA-1", "filesha256": "SHA-256"}[name]
        return f"the file's {algorithm} hash {is_} in the list {plain}"
    if name == "asn1":
        problems = [part.strip() for part in value.split(",") if not part.strip().startswith(("absolute_offset", "relative_offset"))]
        return f"its ASN.1 data shows one of these problems: {', '.join(problems)}"
    if name == "dnp3_ind":
        return f"the DNP3 indications include {_named_list_words(_listed(value)[0], 'or')}"
    if name == "cvs":
        return "the CVS Entry line is malformed" if value == "invalid-entry" else f"the CVS check `{value}` holds"
    if name == "http_header_test":
        field = re.search(r"field\s+([\w-]+)", value)
        if field and "absent" in value:
            return f"the HTTP message has no {field.group(1)} header"
        return f"the HTTP header test `{value}` holds"
    return None


def _rule_header_checks(rule_text: Any) -> list[str]:
    """Describe ICMP type/code tests and Suricata engine-event triggers."""
    text = str(rule_text or "")
    start, end = text.find("("), text.rfind(")")
    if start < 0 or end <= start:
        return []

    options: dict[str, str] = {}
    events: list[str] = []
    numbers: list[str] = []
    protocols: list[str] = []
    for match in _RULE_OPTION_RE.finditer(text[start + 1:end]):
        name = match.group(1).lower()
        value = (match.group(2) or "").strip()
        if name == "sameip":
            numbers.append("the source and destination addresses are the same")
        elif name == "ftpbounce":
            numbers.append("the FTP PORT command names another host than the client's (an FTP bounce)")
        if not value:
            continue
        if name in ("itype", "icode"):
            options[name] = value
        elif name == "ip_proto":
            protocols.append(value)
        elif name in _NUMBER_CHECKS:
            label, unit = _NUMBER_CHECKS[name]
            numbers.append(f"{label} {_compared(value, unit)}")
        elif name in ("flags", "tcp.flags"):
            numbers.append(_bits_check(value, _TCP_FLAG_NAMES, "TCP flags"))
        elif name == "fragbits":
            numbers.append(_bits_check(value, _FRAG_BIT_NAMES, "IP fragment bits"))
        elif name == "ipopts":
            numbers.append(
                "the packet has an IP option" if value.lower() == "any"
                else f"the packet has the IP option {_IP_OPTION_NAMES.get(value.lower(), value)}"
            )
        elif name == "stream_size":
            numbers.append(_stream_size(value))
        elif name == "ssl_state":
            states = [_TLS_STATES.get(state.strip().lstrip("!"), state.strip()) for state in value.split("|")]
            numbers.append(
                ("the TLS handshake is not at a " if value.startswith("!") else "the TLS handshake is at a ")
                + _named_list_words(states, "or") + " message"
            )
        elif name in _ENGINE_EVENT_SOURCES:
            events.append(
                f"Suricata's {_ENGINE_EVENT_SOURCES[name]} reports the "
                f"`{value}` event"
            )
        elif name in _WORDED_BY_NAME:
            words = _option_words(name, value)
            if words:
                numbers.append(words)

    # Rules may list icode before itype; the code's name depends on the type.
    checks = _header_literal_checks(text)
    if protocols:
        checks.append(_ip_protocols(protocols))
    icmp_type = options.get("itype")
    type_number = int(icmp_type) if icmp_type and icmp_type.isdigit() else None
    if icmp_type:
        label = _ICMP_TYPE_NAMES.get(type_number)
        checks.append(
            f"the ICMP type is {icmp_type}" + (f" ({label})" if label else "")
        )
    icmp_code = options.get("icode")
    if icmp_code:
        codes = _ICMP_CODE_NAMES.get(type_number, {})
        label = codes.get(int(icmp_code)) if icmp_code.isdigit() else None
        checks.append(
            f"the ICMP code is {icmp_code}" + (f" ({label})" if label else "")
        )
    return checks + numbers + events


_BUILTIN_COMPONENT_RE = re.compile(r"^\(([\w.-]+)\)")


def _describe_builtin_rule(alert: Mapping[str, Any]) -> str | None:
    """Describe a Snort built-in rule (GID other than 1), which has no rule text."""
    try:
        gid = int(alert.get("gid"))
    except (TypeError, ValueError):
        return None
    if gid <= 1 or str(alert.get("engine") or "").lower() != "snort":
        return None
    # Built-in messages name the component first, e.g. "(stream_tcp) ...".
    match = _BUILTIN_COMPONENT_RE.match(str(alert.get("msg") or ""))
    source = f"Snort's {match.group(1)} component" if match else "Snort itself"
    return (
        f"A built-in Snort rule ({gid}:{alert.get('sid')}): {source} raised this "
        "event while decoding or inspecting the traffic. Built-in rules have no "
        "rule text; the message names the check that failed."
    )


def _describe_condition(condition: Mapping[str, Any]) -> str:
    """One content or pcre check, its pattern in words with no backslashes
    (bytes as 0x81), so that it reads the same in every JSON viewer; the
    rule text keeps the pattern as written."""
    if condition.get("type") in ("byte_test", "byte_jump", "isdataat"):
        return _byte_check(str(condition["type"]), str(condition.get("value") or ""))
    pattern = str(condition.get("pattern") or "")
    buffer = condition.get("buffer")
    negated = condition.get("negated")
    if condition.get("type") == "pcre":
        words, modifier_buffer = read_pcre(pattern)
        buffer = buffer or modifier_buffer
    else:
        words = read_content(pattern)
    where = f"the {buffer}" if buffer else "the inspected data"
    plural = bool(buffer) and str(buffer).endswith("s")
    # What the rule's transforms did to it first: "(with a dot put before it)".
    if condition.get("transforms"):
        where += f" ({', '.join(condition['transforms'])})"
    if condition.get("type") == "size":
        return f"{where} {'are' if plural else 'is'} {_compared(str(condition.get('value') or ''), ' bytes')} long"
    if condition.get("type") == "pcre":
        verb = ("do not match" if plural else "does not match") if negated else (
            "match" if plural else "matches"
        )
        return f"{where} {verb} the regular expression" + (
            f": {words}" if words else " in the rule text"
        )
    position = dict(condition.get("position") or {})
    starts, ends = position.pop("startswith", None), position.pop("endswith", None)
    if starts and ends:
        verb = ("are not" if plural else "is not") if negated else ("are" if plural else "is")
        verb += " exactly"
    elif starts or ends:
        word = "start with" if starts else "end with"
        verb = (f"do not {word}" if plural else f"does not {word}") if negated else (
            word if plural else word.replace("start", "starts").replace("end ", "ends ")
        )
    else:
        verb = ("do not contain" if plural else "does not contain") if negated else (
            "contain" if plural else "contains"
        )
    text = f"{where} {verb} {words or 'the pattern in the rule text'}"
    if position:
        text += f" {_position_words(position)}"
    if condition.get("nocase"):
        text += " (case-insensitive)"
    return text


# Every option a description words, or leaves out as no check of the
# traffic; any other a rule has is named after the words, so that no check
# goes unsaid (18 Dec 2026).
_KNOWN_OPTIONS = frozenset({
    *_RULE_BUFFER_LABELS, *_TRANSFORM_WORDS, *_NUMBER_CHECKS, *_ENGINE_EVENT_SOURCES,
    *_WORDED_BY_NAME, *_NOT_CHECKS, *_POSITIONS,
    "content", "pcre", "startswith", "endswith", "byte_test", "byte_jump", "isdataat",
    "bsize", "bufferlen", "sameip", "itype", "icode", "ip_proto", "flags", "tcp.flags",
    "fragbits", "ipopts", "stream_size", "ssl_state", "service", "flow", "soid",
})


def _unworded_options(rule_text: Any) -> list[str]:
    """The options in a rule's text its description has no words for, each
    once, as the rule writes them ("asn1:double_overflow")."""
    text = str(rule_text or "")
    start, end = text.find("("), text.rfind(")")
    if start < 0 or end <= start:
        return []
    found: list[str] = []
    for match in _RULE_OPTION_RE.finditer(text[start + 1:end]):
        if match.group(1).lower() in _KNOWN_OPTIONS:
            continue
        value = (match.group(2) or "").strip()
        written = f"{match.group(1)}:{value}" if value else match.group(1)
        if written not in found:
            found.append(written)
    return found


def _describe_rule_logic(
    rule: dict[str, Any],
) -> str:
    """Describe what a rule inspects, using only the rule's own fields."""
    protocol = str(rule.get("protocol") or "").upper()
    # From the rule's own text when the caller gives only that.
    service = str(rule.get("service") or _rule_option(rule.get("rule_text"), "service"))
    flow = str(rule.get("flow") or _rule_option(rule.get("rule_text"), "flow"))
    conditions = _rule_conditions(rule.get("rule_text"))
    patterns = [] if conditions else _content_patterns(rule)

    if not (protocol or service or flow or patterns or conditions):
        return (
            "The traffic matched the conditions "
            "defined by the IDS rule."
        )

    sentence = (
        # Suricata's "pkthdr" rules see every packet, whatever its protocol.
        "The rule inspects packet headers"
        if protocol == "PKTHDR"
        else f"The rule inspects {protocol} traffic"
        if protocol
        else "The rule inspects traffic"
    )

    if service:
        sentence += f" for the {service} service"

    if "to_server" in flow:
        sentence += " sent to a server"
    elif "to_client" in flow:
        sentence += " sent to a client"

    if "established" in flow:
        sentence += " in an established session"

    sentence += "."

    described = _rule_header_checks(rule.get("rule_text")) + [
        _describe_condition(item) for item in conditions[:_LISTED_CONDITIONS]
    ]
    if described:
        # Semicolons between the checks: a pattern's words have commas.
        joiner = "; and " if len(described) > 1 else ""
        sentence += (
            " It alerts only when "
            + ("; ".join(described[:-1]) + joiner if len(described) > 1 else "")
            + described[-1]
            + "."
        )
        if len(conditions) > _LISTED_CONDITIONS:
            sentence += f" The rule has {len(conditions) - _LISTED_CONDITIONS} further condition(s)."
    elif patterns:
        listed = "; ".join(read_content(pattern) or f"`{pattern}`" for pattern in patterns[:5])
        sentence += f" It looks for: {listed}."

    # What a DNS rule's header bytes (0x81, 0x85) mean.
    dns = dns_header_words(str(rule.get("rule_text") or ""))
    if dns:
        sentence += f" {dns}"

    # A Snort shared-object rule: its text is a stub.
    soid = _rule_option(rule.get("rule_text"), "soid")
    if soid:
        sentence += (
            f" This is a compiled Snort rule (soid {soid}): its real checks are in compiled code "
            "that Snort loads, not in this rule text, so the text shows only part of what it looks for."
        )

    unworded = _unworded_options(rule.get("rule_text"))
    if unworded:
        sentence += (
            f" It also tests {_named_list_words([f'`{option}`' for option in unworded])}, "
            "which these words leave out."
        )

    return sentence


def _describe_observation(alert: Mapping[str, Any], message: str) -> str:
    """State what the IDS recorded, using only the alert's own fields."""
    engine = str(alert.get("engine") or "The IDS").strip()
    engine = engine[:1].upper() + engine[1:]
    protocol = str(alert.get("protocol") or "").upper()

    def endpoint(addr_key: str, port_key: str, combined_key: str) -> str | None:
        addr = alert.get(addr_key)
        port = alert.get(port_key)
        if addr:
            return f"{addr}:{port}" if port not in (None, "") else str(addr)
        combined = alert.get(combined_key)
        return str(combined) if combined else None

    source = endpoint("src_addr", "src_port", "src")
    destination = endpoint("dst_addr", "dst_port", "dst")

    sentence = f"{engine} recorded"
    sentence += f" {protocol} traffic" if protocol else " traffic"
    if source or destination:
        sentence += (
            f" from {source or 'an unrecorded source'}"
            f" to {destination or 'an unrecorded destination'}"
        )
    service = alert.get("service")
    if service:
        sentence += f" ({service})"
    sentence += f" that matched the rule '{message}'."
    sentence += (
        " Payload bytes are not part of this alert record, so the exact "
        "matched content is not shown."
        if not alert.get("http_method") and not alert.get("http")
        else ""
    )
    return sentence


# Guidance sentences that do not depend on the particular rule: they are added
# for every alert, or for every rule with or without CVEs. Exports that list
# many rules state them once instead of repeating them per rule.
MEANING_WITHOUT_CVES = (
    "This alert shows that traffic matched the detection rule. Whether the "
    "activity is malicious depends on the source, target, environment, and "
    "surrounding events."
)
MEANING_CVE_CAVEAT = (
    "This association provides vulnerability context; the alert alone does "
    "not prove that the affected software is installed or that exploitation "
    "succeeded."
)
MEANING_NOTE_CAVEAT = "The alert itself still does not prove successful exploitation."
CHECK_FALSE_POSITIVES = (
    "Check for the documented false-positive conditions before treating the "
    "alert as malicious: "
)
CHECK_AFFECTED_PRODUCT = (
    "Verify whether the destination system actually runs an affected product "
    "or version."
)
CHECK_CONTEXT = (
    "Review the source and destination addresses, the surrounding network "
    "activity, and any follow-up connections."
)
ACTION_KEV_PRIORITY = (
    "Prioritize checking the affected asset because an associated CVE is "
    "present in CISA KEV."
)
ACTION_CONFIRM_EXPECTED = "Confirm whether this traffic is expected in the environment."
ACTION_REVIEW_LOGS = (
    "Review surrounding IDS alerts and host logs before concluding that "
    "compromise occurred."
)


def _build_explanation(
    alert: dict[str, Any],
    base: dict[str, Any],
    cves: list[str],
    mitre_ids: list[str],
    vulnerabilities: dict[str, Any],
) -> dict[str, Any]:

    rule = base.get(
        "rule",
        {},
    )

    documentation = base.get(
        "documentation",
        {},
    )

    if not isinstance(
        rule,
        dict,
    ):
        rule = {}

    if not isinstance(
        documentation,
        dict,
    ):
        documentation = {}

    message = (
        alert.get("msg")
        or rule.get("msg")
        or "Unknown IDS alert"
    )

    # The vendor documentation stays in detection.documentation. Vendor text
    # for many Snort rules is a copy of the NVD CVE description, which says
    # nothing about this alert, so the analysis is built from the alert and
    # the rule text instead.
    explanation_text = _describe_observation(alert, str(message))
    why_triggered = (
        not rule.get("rule_text") and _describe_builtin_rule(alert)
    ) or _describe_rule_logic(rule)

    known_usage = (
        documentation.get(
            "known_usage"
        )
        or ""
    )

    false_positives = (
        documentation.get(
            "false_positives"
        )
        or ""
    )

    vulnerability_note = (
        documentation.get(
            "rule_vulnerability"
        )
        or ""
    )

    known_exploited_cves = [
        cve
        for cve, info in vulnerabilities.items()
        if info.get(
            "cisa_kev"
        )
    ]

    if cves:

        cve_sentence = (
            f"The rule is associated with "
            f"{len(cves)} CVE"
            f"{'' if len(cves) == 1 else 's'}: "
            f"{', '.join(cves)}."
        )

        meaning = cve_sentence

        if known_exploited_cves:

            meaning += (
                " At least one of those CVEs is "
                "listed in CISA's Known Exploited "
                "Vulnerabilities catalog."
            )

        meaning += f" {MEANING_CVE_CAVEAT}"

    elif vulnerability_note:

        meaning = str(
            vulnerability_note
        )

        meaning += f" {MEANING_NOTE_CAVEAT}"

    else:

        meaning = MEANING_WITHOUT_CVES

    what_to_check: list[str] = []

    if false_positives:
        what_to_check.append(
            f"{CHECK_FALSE_POSITIVES}{false_positives}"
        )

    if cves:

        what_to_check.append(CHECK_AFFECTED_PRODUCT)

    what_to_check.append(CHECK_CONTEXT)

    action_items: list[str] = []

    if known_exploited_cves:

        action_items.append(ACTION_KEV_PRIORITY)

    if cves:
        highest = _highest_cvss(vulnerabilities)
        score = highest["base_score"] if highest else None
        basis = _cvss_basis_note(highest["version"]) if highest else ""

        if score is None:
            action_items.append(
                "Check the affected product/version and "
                "apply the vendor or operating-system "
                "security update when applicable."
            )
        elif known_exploited_cves or score >= 9.0:
            action_items.append(
                f"Check this destination first: {highest['cve']} scores "
                f"{score:g}{basis}. Verify the affected product/version and "
                "apply the vendor or operating-system security update if it "
                "is affected."
            )
        elif score >= 7.0:
            action_items.append(
                f"Check the destination during routine triage: the highest "
                f"associated CVE, {highest['cve']}, scores {score:g}{basis}. "
                "Apply the vendor update if the affected product/version is "
                "present."
            )
        else:
            action_items.append(
                f"Treat the associated CVEs as context: the highest, "
                f"{highest['cve']}, scores {score:g}{basis}. Verify the "
                "product/version only if this traffic is unexpected for the "
                "destination."
            )

    if not cves:

        action_items.append(ACTION_CONFIRM_EXPECTED)

    action_items.append(ACTION_REVIEW_LOGS)

    return {
        "title": str(message),
        "explanation_source": (
            "alert_fields_and_rule_text"
            if rule.get("rule_text")
            else "alert_fields_and_rule_fields"
        ),
        "what_happened": str(
            explanation_text
        ),
        "why_triggered": str(
            why_triggered
        ),
        "what_it_means": meaning,
        "known_usage": str(
            known_usage
        ),
        "false_positives": str(
            false_positives
        ),
        "what_to_check": what_to_check,
        "recommended_actions": action_items,
        "mitre_context": mitre_ids,
        "confidence_note": (
            "This intelligence is deterministic and "
            "source-backed. It explains the detection "
            "and its vulnerability context; it does "
            "not infer compromise."
        ),
    }


def build_extended_alert_intelligence_context(
    alert: dict[str, Any],
    force_refresh: bool = False,
    allow_network: bool = True,
) -> dict[str, Any]:

    base = build_alert_intelligence_context(
        alert
    )

    cves = sorted(
        set(_rule_reference_cves(base.get("rule", {})))
        | set(
            _recursive_ids(
                base.get(
                    "rule",
                    {},
                ),
                CVE_RE,
            )
        )
        | set(
            _recursive_ids(
                base.get(
                    "documentation",
                    {},
                ),
                CVE_RE,
            )
        )
        | set(
            _recursive_ids(
                alert,
                CVE_RE,
            )
        )
    )

    mitre_ids = sorted(
        set(
            _recursive_ids(
                base.get(
                    "rule",
                    {},
                ),
                MITRE_RE,
            )
        )
        | set(
            _recursive_ids(
                base.get(
                    "documentation",
                    {},
                ),
                MITRE_RE,
            )
        )
        | set(
            _recursive_ids(
                alert,
                MITRE_RE,
            )
        )
    )

    vulnerabilities: dict[str, Any] = {}

    epss_records: dict[str, Any] = {}

    if allow_network and cves:
        epss_records = _fetch_epss(
            cves,
            force=force_refresh,
        )

    max_cvss: float | None = None
    max_epss: float | None = None
    known_exploited = False

    for cve in cves:

        nvd_raw = (
            _fetch_nvd(
                cve,
                force=force_refresh,
            )
            if allow_network
            else _load_cached_nvd(
                cve
            )
        )

        nvd_summary = _extract_nvd_summary(
            nvd_raw
        )

        kev = _get_kev(
            cve
        )

        epss_payload = epss_records.get(
            cve
        )

        epss_data = {}

        if isinstance(
            epss_payload,
            dict,
        ):

            epss_data = epss_payload.get(
                "data",
                {}
            )

            if isinstance(
                epss_data,
                list,
            ):

                epss_data = (
                    epss_data[0]
                    if epss_data
                    else {}
                )

        circl_payload = None

        if allow_network:
            circl_payload = _fetch_circl(
                cve,
                force=force_refresh,
            )

        epss_score = None
        epss_percentile = None

        try:

            if epss_data.get(
                "epss"
            ) is not None:
                epss_score = float(
                    epss_data[
                        "epss"
                    ]
                )

            if epss_data.get(
                "percentile"
            ) is not None:
                epss_percentile = float(
                    epss_data[
                        "percentile"
                    ]
                )

        except (
            TypeError,
            ValueError,
        ):
            pass

        cvss = nvd_summary.get(
            "cvss"
        )

        cvss_score = None

        if isinstance(
            cvss,
            dict,
        ):

            try:

                if cvss.get(
                    "base_score"
                ) is not None:
                    cvss_score = float(
                        cvss[
                            "base_score"
                        ]
                    )

            except (
                TypeError,
                ValueError,
            ):
                pass

        if (
            cvss_score is not None
            and (
                max_cvss is None
                or cvss_score > max_cvss
            )
        ):
            max_cvss = cvss_score

        if (
            epss_score is not None
            and (
                max_epss is None
                or epss_score > max_epss
            )
        ):
            max_epss = epss_score

        if kev:
            known_exploited = True

        vulnerabilities[cve] = {
            "nvd": nvd_summary,
            "cisa_kev": kev,
            "epss": {
                "score": epss_score,
                "percentile": epss_percentile,
                "raw": epss_data,
            },
            "circl": (
                _extract_circl_summary(
                    circl_payload
                )
                if circl_payload
                else {}
            ),
        }

    mitre_enrichment = {}

    for technique_id in mitre_ids:

        details = (
            _find_project_mitre_details(
                technique_id
            )
        )

        if details:
            mitre_enrichment[
                technique_id
            ] = details

    highest_cvss = _highest_cvss(vulnerabilities)
    max_cvss = highest_cvss["base_score"] if highest_cvss else None

    priority = _priority_guidance(
        max_cvss,
        max_epss,
        known_exploited,
        highest_cvss["version"] if highest_cvss else None,
    )

    explanation = _build_explanation(
        alert,
        base,
        cves,
        mitre_ids,
        vulnerabilities,
    )

    references: list[dict[str, str]] = []

    for source_name, url in [
        (
            "NVD",
            NVD_API,
        ),
        (
            "FIRST EPSS",
            EPSS_API,
        ),
        (
            "CIRCL Vulnerability-Lookup",
            CIRCL_API,
        ),
        (
            "CISA KEV",
            "https://www.cisa.gov/"
            "known-exploited-vulnerabilities-catalog",
        ),
    ]:

        references.append(
            {
                "source": source_name,
                "url": url,
            }
        )

    for cve, info in vulnerabilities.items():

        nvd = info.get(
            "nvd",
            {}
        )

        for reference in nvd.get(
            "references",
            [],
        ):

            if not isinstance(
                reference,
                dict,
            ):
                continue

            url = reference.get(
                "url"
            )

            if url:

                references.append(
                    {
                        "source": (
                            reference.get(
                                "source"
                            )
                            or f"NVD {cve}"
                        ),
                        "url": str(
                            url
                        ),
                    }
                )

        for url in info.get(
            "circl",
            {}
        ).get(
            "urls",
            [],
        ):

            references.append(
                {
                    "source": (
                        f"CIRCL {cve}"
                    ),
                    "url": str(
                        url
                    ),
                }
            )

    deduped_references = []
    seen_urls: set[str] = set()

    for reference in references:

        url = reference.get(
            "url"
        )

        if not url or url in seen_urls:
            continue

        seen_urls.add(url)
        deduped_references.append(
            reference
        )

    return {
        "alert": alert,
        "base_intelligence": base,
        "identifiers": {
            "cves": cves,
            "mitre_attack": mitre_ids,
        },
        "vulnerabilities": vulnerabilities,
        "mitre_enrichment": mitre_enrichment,
        "risk_context": {
            "priority_guidance": priority,
            "highest_cvss": max_cvss,
            "highest_cvss_detail": highest_cvss,
            "highest_epss": max_epss,
            "known_exploited": known_exploited,
            "known_exploited_cves": [
                cve
                for cve, info in vulnerabilities.items()
                if info.get(
                    "cisa_kev"
                )
            ],
            "disclaimer": (
                "This is vulnerability-priority context, "
                "not proof that the alert is malicious or "
                "that exploitation succeeded."
            ),
        },
        "explanation": explanation,
        "references": deduped_references,
        "retrieved_at": _now_iso(),
        "sources": {
            "rule_database": (
                "data/lab/rules/ids_rules.db"
            ),
            "rule_documentation": (
                "data/json/"
                "rule_docs_preprocessed_by_sid.json"
            ),
            "nvd": NVD_API,
            "epss": EPSS_API,
            "cisa_kev": (
                "CISA Known Exploited "
                "Vulnerabilities Catalog"
            ),
            "circl": CIRCL_API,
        },
    }


__all__ = [
    "build_extended_alert_intelligence_context",
]
