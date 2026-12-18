from ids.alert_intelligence import _clean_documentation
from ids.extended_alert_intelligence import (
    _content_patterns,
    _describe_rule_logic,
    _rule_reference_cves,
)


def test_snort_style_references_become_cve_ids():
    rule = {"references_json": '["cve,2014-6271", "cve,2014-6277", "url,example.com"]'}
    assert _rule_reference_cves(rule) == ["CVE-2014-6271", "CVE-2014-6277"]


def test_reference_parsing_is_defensive():
    assert _rule_reference_cves(None) == []
    assert _rule_reference_cves({}) == []
    assert _rule_reference_cves({"references_json": "not json"}) == []
    assert _rule_reference_cves({"references_json": ["CVE,2014-6271"]}) == ["CVE-2014-6271"]


def test_content_patterns_handle_both_stored_shapes():
    snort = {"content_matches_json": '["\\"() {\\",fast_pattern,nocase"]'}
    suricata = {"content_matches_json": '[" HTTP/1.", "\\"|28 29 20 7b|\\"; fast_pattern"]'}
    assert _content_patterns(snort) == ["() {"]
    assert _content_patterns(suricata) == ["HTTP/1.", "|28 29 20 7b|"]


def test_rule_logic_description_uses_only_rule_fields():
    rule = {
        "protocol": "tcp",
        "service": "http",
        "flow": "to_server,established",
        "content_matches_json": '["\\"() {\\",fast_pattern,nocase"]',
    }
    text = _describe_rule_logic(rule)
    assert "TCP traffic" in text and "http service" in text
    assert "sent to a server" in text and "established session" in text
    assert "`() {`" in text


def test_rule_logic_falls_back_when_rule_has_no_detail():
    assert _describe_rule_logic({}) == "The traffic matched the conditions defined by the IDS rule."


def test_placeholder_documentation_is_dropped_but_real_text_kept():
    cleaned = _clean_documentation(
        {
            "rule_explanation": "None provided",
            "what_to_look_for": "No information provided.",
            "known_usage": "No public information",
            "false_positives": "No known false positives",
            "msg": "x",
            "sid": 401,
        }
    )
    assert "rule_explanation" not in cleaned
    assert "what_to_look_for" not in cleaned
    assert "known_usage" not in cleaned
    assert cleaned["false_positives"] == "No known false positives"
    assert cleaned["sid"] == 401


SNORT_SHELLSHOCK_RULE = (
    'alert tcp $EXTERNAL_NET any -> $HOME_NET $HTTP_PORTS ( msg:"OS-OTHER Bash CGI '
    'environment variable injection attempt"; flow:to_server,established; http_header; '
    'content:"() {",fast_pattern,nocase; metadata:policy balanced-ips drop; service:http; '
    'reference:cve,2014-6271; classtype:attempted-admin; sid:31978; rev:5; )'
)
SURICATA_SHELLSHOCK_RULE = (
    'alert http any any -> $HTTP_SERVERS any (msg:"ET WEB_SERVER Possible CVE-2014-6271 '
    'Attempt in Headers"; flow:established,to_server; http.header; content:"|28 29 20 7b|"; '
    'fast_pattern; content:"bash|20 2d|c"; reference:url,example.com; sid:2019232; rev:7;)'
)


def test_rule_conditions_track_snort_buffer_and_nocase():
    from ids.extended_alert_intelligence import _rule_conditions

    assert _rule_conditions(SNORT_SHELLSHOCK_RULE) == [{
        "type": "content", "buffer": "HTTP headers", "pattern": "() {",
        "negated": False, "nocase": True,
    }]


def test_rule_conditions_decode_printable_hex_and_keep_order():
    from ids.extended_alert_intelligence import _rule_conditions

    conditions = _rule_conditions(SURICATA_SHELLSHOCK_RULE)
    assert [c["decoded"] for c in conditions] == ["() {", "bash -c"]
    assert all(c["buffer"] == "HTTP headers" for c in conditions)
    assert conditions[0]["pattern"] == "|28 29 20 7b|"


def test_rule_conditions_handle_negation_pcre_and_binary_hex():
    from ids.extended_alert_intelligence import _describe_rule_logic, _rule_conditions

    rule_text = (
        'alert tcp any any -> any any (msg:"x"; http.uri; content:!"/ok"; '
        'pcre:"/a+b/i"; pkt_data; content:"|00 01|"; sid:1;)'
    )
    conditions = _rule_conditions(rule_text)
    assert conditions[0]["negated"] is True
    assert conditions[1]["type"] == "pcre"
    assert "decoded" not in conditions[2]
    text = _describe_rule_logic({"protocol": "tcp", "rule_text": rule_text})
    assert "the HTTP URI does not contain `/ok`" in text
    assert (
        "the HTTP URI matches the regular expression: `a`, 1 or more times, "
        "then `b` (case-insensitive)"
    ) in text
    assert "the packet payload contains the bytes 0x00 0x01" in text


def test_rule_logic_words_patterns_without_backslashes():
    # A JSON file writes each backslash twice, so \x81 would read differently
    # from one program to the next; the rule text keeps the pattern as written.
    rule_text = (
        'alert udp $DNS_SERVERS 53 -> any any (msg:"ET DNS Standard query response, '
        'Refused"; pcre:"/^..[\\x81\\x82\\x83\\x84\\x85\\x86\\x87]\\x85/"; '
        'classtype:not-suspicious; sid:2001119; rev:6;)'
    )
    assert _describe_rule_logic({"protocol": "udp", "rule_text": rule_text}) == (
        "The rule inspects UDP traffic. It alerts only when the source port is 53; and "
        "the inspected data matches the regular expression: at the start, any 2 bytes "
        "other than 0x0a, then a byte from 0x81 to 0x87, then the byte 0x85."
        " Read as the DNS header (RFC 1035): bytes 1-2, the transaction ID, can be any value without a 0x0a byte; "
        "byte 3 (0x81 to 0x87) means a response (QR=1) to a standard query (opcode 0, QUERY), "
        "with at least one of AA (authoritative answer), TC (truncated) or RD (recursion desired) "
        "set; byte 4 (0x85) means RA (recursion available) set, AD (authenticated data) not set, "
        "CD (checking disabled) not set, response code 5, Refused (the server refused to answer)."
    )
    rule_text = (
        'alert ip any any -> any any ( msg:"LOCAL test rule with escaped content"; '
        'ip_proto:2; content:"|11|",depth 1; content:"Host|3A| x\\;y"; '
        'pcre:"/[[:alpha:]]+/"; sid:1000001; rev:1; )'
    )
    text = _describe_rule_logic({"protocol": "ip", "rule_text": rule_text})
    assert text == (
        "The rule inspects IP traffic. It alerts only when the IP protocol is 2 (IGMP); "
        "the inspected data contains the byte 0x11 as its first byte; the inspected data contains "
        "`Host: x;y`; and the inspected data matches the regular expression in the rule text."
    )
    assert "\\" not in text


def test_rule_logic_words_the_numbers_a_rule_tests() -> None:
    # 2101620 "GPL INFO TRAFFIC Non-Standard IP protocol", as Suricata loads it.
    rule_text = (
        'alert ip $EXTERNAL_NET any -> $HOME_NET any (msg:"GPL INFO TRAFFIC '
        'Non-Standard IP protocol"; ip_proto:!1; ip_proto:!2; ip_proto:!47; '
        'ip_proto:!50; ip_proto:!51; ip_proto:!6; ip_proto:!89; ip_proto:!17; '
        'sid:2101620; rev:7;)'
    )
    assert _describe_rule_logic({"protocol": "ip", "rule_text": rule_text}) == (
        "The rule inspects IP traffic. It alerts only when the IP protocol is not "
        "1 (ICMP), 2 (IGMP), 47 (GRE), 50 (ESP), 51 (AH), 6 (TCP), 89 (OSPF) or 17 (UDP)."
    )
    rule_text = (
        'alert tcp any any -> any any (msg:"x"; flags:S,12; dsize:>100; window:!1024; '
        'ttl:<5; fragbits:M+; ipopts:lsrr; stream_size:server,>,1000; sid:1;)'
    )
    assert _describe_rule_logic({"protocol": "tcp", "rule_text": rule_text}) == (
        "The rule inspects TCP traffic. It alerts only when the TCP flags are exactly SYN "
        "(ignoring CWR and ECE); the payload size is more than 100 bytes; the TCP window "
        "size is not 1024; the IP time-to-live (TTL) is less than 5; the IP fragment bits "
        "include More Fragments; the packet has the IP option Loose Source Routing; and "
        "the server has sent more than 1000 bytes so far."
    )
    rule_text = 'alert tcp any any -> any any (msg:"x"; flags:FPU*; dsize:10<>20; sameip; sid:1;)'
    assert _describe_rule_logic({"protocol": "tcp", "rule_text": rule_text}) == (
        "The rule inspects TCP traffic. It alerts only when the TCP flags include FIN, PSH "
        "or URG; the payload size is between 10 and 20 bytes; and the source and "
        "destination addresses are the same."
    )


def test_rule_logic_uses_rule_text_conditions():
    text = _describe_rule_logic({
        "protocol": "tcp", "service": "http", "flow": "to_server,established",
        "rule_text": SNORT_SHELLSHOCK_RULE,
    })
    assert "the HTTP headers contain `() {` (case-insensitive)" in text
    assert "metadata" not in text and "policy" not in text


def test_explanation_describes_alert_not_vendor_cve_text():
    from ids.extended_alert_intelligence import _build_explanation

    nvd_text = "GNU Bash through 4.3 processes trailing strings after function definitions."
    explanation = _build_explanation(
        {
            "engine": "snort", "msg": "OS-OTHER Bash CGI", "protocol": "TCP",
            "src_addr": "192.168.50.141", "src_port": 36788,
            "dst_addr": "192.168.50.114", "dst_port": 80, "service": "http",
        },
        {
            "rule": {"protocol": "tcp", "rule_text": SNORT_SHELLSHOCK_RULE},
            "documentation": {
                "rule_explanation": nvd_text,
                "what_to_look_for": "This rule alerts when attempts to exploit CVE-2014-6278 are detected",
            },
        },
        ["CVE-2014-6271", "CVE-2014-6278"], [], {},
    )

    assert nvd_text not in explanation["what_happened"]
    assert "192.168.50.141:36788 to 192.168.50.114:80" in explanation["what_happened"]
    assert "not shown" in explanation["what_happened"]
    assert "`() {`" in explanation["why_triggered"]
    assert "CVE-2014-6278" not in explanation["why_triggered"]
    assert explanation["explanation_source"] == "alert_fields_and_rule_text"
    assert explanation["why_triggered"] not in explanation["what_to_check"]


def _vuln(version, score, kev=None):
    return {"nvd": {"cvss": {"version": version, "base_score": score}}, "cisa_kev": kev}


def test_highest_cvss_prefers_v3_over_higher_v2():
    from ids.extended_alert_intelligence import _highest_cvss

    highest = _highest_cvss({
        "CVE-2014-6271": _vuln("3.1", 9.8),
        "CVE-2014-6277": _vuln("2.0", 10.0),
    })
    assert highest == {
        "cve": "CVE-2014-6271", "base_score": 9.8,
        "version": "3.1", "basis": "cvss_v3_or_later",
    }


def test_highest_cvss_falls_back_to_v2_and_label_says_so():
    from ids.extended_alert_intelligence import _highest_cvss, _priority_guidance

    highest = _highest_cvss({"CVE-2001-0001": _vuln("2.0", 9.3)})
    assert highest["basis"] == "cvss_v2"

    label = _priority_guidance(highest["base_score"], None, False, highest["version"])
    assert label["label"] == "Critical vulnerability context"
    assert "no CVSS v3 score is available" in label["reason"]


def _actions(vulnerabilities):
    from ids.extended_alert_intelligence import _build_explanation

    return _build_explanation(
        {"msg": "x"}, {"rule": {}, "documentation": {}},
        sorted(vulnerabilities), [], vulnerabilities,
    )["recommended_actions"]


def test_recommendations_scale_with_cvss():
    critical = _actions({"CVE-1": _vuln("3.1", 9.8)})
    high = _actions({"CVE-1": _vuln("3.1", 7.5)})
    low = _actions({"CVE-1": _vuln("3.1", 4.3)})

    assert critical[0].startswith("Check this destination first: CVE-1 scores 9.8 (CVSS v3.1)")
    assert high[0].startswith("Check the destination during routine triage")
    assert low[0].startswith("Treat the associated CVEs as context")
    assert not any("security update" in item for item in low)


def test_kev_raises_low_score_to_top_tier():
    actions = _actions({"CVE-1": _vuln("3.1", 5.0, kev={"cveID": "CVE-1"})})

    assert actions[0].startswith("Prioritize checking the affected asset")
    assert actions[1].startswith("Check this destination first")


def test_cve_without_score_keeps_generic_advice():
    actions = _actions({"CVE-1": {"nvd": {}}})

    assert "Check the affected product/version" in actions[0]


def test_rule_logic_names_icmp_type_before_code():
    # Snort lists icode before itype in this rule.
    rule_text = (
        'alert icmp $EXTERNAL_NET any -> $HOME_NET any ( msg:"PROTOCOL-ICMP '
        'Destination Unreachable Network Unreachable"; icode:0; itype:3; '
        'classtype:misc-activity; sid:401; rev:9; )'
    )
    assert _describe_rule_logic({"protocol": "icmp", "rule_text": rule_text}) == (
        "The rule inspects ICMP traffic. It alerts only when the ICMP type is 3 "
        "(Destination Unreachable); and the ICMP code is 0 (Network Unreachable)."
    )


def test_rule_logic_describes_suricata_stream_events():
    rule_text = (
        'alert tcp any any -> any any (msg:"SURICATA STREAM ESTABLISHED packet out '
        'of window"; stream-event:est_packet_out_of_window; threshold:type backoff, '
        'track by_flow, count 1, multiplier 10; classtype:protocol-command-decode; '
        'sid:2210020; rev:3;)'
    )
    assert _describe_rule_logic({"protocol": "tcp", "rule_text": rule_text}) == (
        "The rule inspects TCP traffic. It alerts only when Suricata's TCP stream "
        "engine reports the `est_packet_out_of_window` event."
    )


def test_rule_logic_names_literal_header_addresses_and_ports():
    # Fires on every IPv6 packet to a multicast address: no content check.
    rule_text = (
        'alert ipv6 any any -> ff00::/8 any (msg:"ET EXPLOIT Possible '
        'CVE-2020-11899 Multicast out-of-bound read"; classtype:attempted-admin; '
        'sid:2030387; rev:2;)'
    )
    assert _describe_rule_logic({"protocol": "ipv6", "rule_text": rule_text}) == (
        "The rule inspects IPV6 traffic. It alerts only when the destination "
        "address is in ff00::/8."
    )
    # $VARIABLES depend on the sensor's configuration and are left out.
    rule_text = (
        'alert udp $DNS_SERVERS 53 -> any any (msg:"ET DNS Standard query '
        'response, Refused"; sid:2001119; rev:6;)'
    )
    assert _describe_rule_logic({"protocol": "udp", "rule_text": rule_text}) == (
        "The rule inspects UDP traffic. It alerts only when the source port is 53."
    )


def test_rule_logic_words_port_ranges():
    from ids.extended_alert_intelligence import _header_literal_checks

    assert _header_literal_checks("alert tcp any 1024: -> any any (") == [
        "the source port is 1024 or higher"
    ]
    assert _header_literal_checks("alert tcp any !:1023 -> any [80,8000:8080] (") == [
        "the source port is not 1023 or lower",
        "the destination port is in 80, 8000 to 8080",
    ]


def test_rule_logic_describes_suricata_packet_header_rules():
    rule_text = (
        'alert pkthdr any any -> any any (msg:"SURICATA IPv4 padding required "; '
        'decode-event:ipv4.opt_pad_required; sid:2200007; rev:2;)'
    )
    assert _describe_rule_logic({"protocol": "pkthdr", "rule_text": rule_text}) == (
        "The rule inspects packet headers. It alerts only when Suricata's packet "
        "decoder reports the `ipv4.opt_pad_required` event."
    )


def test_builtin_snort_rules_are_described_without_rule_text():
    from ids.extended_alert_intelligence import _describe_builtin_rule

    assert _describe_builtin_rule({
        "engine": "snort", "gid": 129, "sid": 15,
        "msg": "(stream_tcp) reset outside window",
    }) == (
        "A built-in Snort rule (129:15): Snort's stream_tcp component raised this "
        "event while decoding or inspecting the traffic. Built-in rules have no "
        "rule text; the message names the check that failed."
    )
    # Text rules (GID 1) and Suricata rules are described from their rule text.
    assert _describe_builtin_rule({"engine": "snort", "gid": 1, "sid": 401}) is None
    assert _describe_builtin_rule({"engine": "suricata", "gid": 129, "sid": 1}) is None


def test_rule_logic_words_excluded_ports_without_exclamation_marks() -> None:
    # 2009208's header, as Suricata loads it.
    rule_text = (
        'alert udp $HOME_NET [!1720,!1722,!2427,!5060,1024:] -> $EXTERNAL_NET '
        '[!1720,!1722,!2427,!5060,1024:] (msg:"x"; dsize:>19; sid:2009208; rev:4;)'
    )
    assert _describe_rule_logic({"protocol": "udp", "rule_text": rule_text}) == (
        "The rule inspects UDP traffic. It alerts only when the source port is 1024 or "
        "higher, but not 1720, 1722, 2427 or 5060; the destination port is 1024 or higher, "
        "but not 1720, 1722, 2427 or 5060; and the payload size is more than 19 bytes."
    )


def test_rule_logic_words_byte_tests_positions_flow_and_compiled_rules() -> None:
    # 1:59597, as Snort 3 loads it: positions inside each content, a byte
    # test, isdataat, and its flow and service from the text alone.
    rule_text = (
        'alert tcp $EXTERNAL_NET any -> $HOME_NET 443 ( msg:"SERVER-OTHER WolfSSL PSK extension buffer '
        'overflow attempt"; flow:to_server,established; isdataat:175; content:"|16 03|",depth 2; '
        'content:"|01|",within 1,distance 3; content:"|00 33|",offset 44; byte_test:2,>,129,4,relative; '
        'service:ssl; reference:cve,2019-11873; )'
    )
    assert _describe_rule_logic({"protocol": "tcp", "rule_text": rule_text}) == (
        "The rule inspects TCP traffic for the ssl service sent to a server in an established session. "
        "It alerts only when the destination port is 443; the inspected data is at least 176 bytes long; "
        "the inspected data contains the bytes 0x16 0x03 within its first 2 bytes; the inspected data "
        "contains the byte 0x01 within 1 byte, 3 bytes after the previous match; the inspected data "
        "contains the bytes 0x00 0x33 from offset 44 on; and the 2 bytes 4 bytes after the previous "
        "match, read as a number, are more than 129."
    )
    # 2009208: Suricata's positions after the content; a bit test.
    rule_text = 'alert udp any any -> any any (msg:"x"; dsize:>19; byte_test:1, &, 16, 19;)'
    assert _describe_rule_logic({"protocol": "udp", "rule_text": rule_text}).endswith(
        "the payload size is more than 19 bytes; and the byte at offset 19, read as a number, "
        "has the bits of 16 (0x10) set."
    )
    rule_text = (
        'alert tcp any any -> any 80 (msg:"x"; content:"GET"; depth:3; content:"/admin"; distance:0; '
        'isdataat:!10,relative; byte_jump:2,0,relative; byte_test:4,!>,1000,0,relative,string,dec;)'
    )
    assert _describe_rule_logic({"protocol": "tcp", "rule_text": rule_text}).endswith(
        "the inspected data contains `GET` within its first 3 bytes; the inspected data contains "
        "`/admin` anywhere after the previous match; there is no data 10 bytes after the previous "
        "match; the 2 bytes right after the previous match, read as a length, give where the next "
        "check starts; and the 4 bytes right after the previous match, written as text and read as a "
        "number, are not more than 1000."
    )
    # 2026774: the TLS handshake state.
    rule_text = (
        'alert tls $HOME_NET any -> $EXTERNAL_NET 853 (msg:"x"; flow:established,to_server; '
        'ssl_state:client_hello|server_hello|client_keyx|server_keyx;)'
    )
    assert _describe_rule_logic({"protocol": "tls", "rule_text": rule_text}).endswith(
        "the TLS handshake is at a Client Hello, Server Hello, client key exchange or server key "
        "exchange message."
    )
    # A compiled (shared-object) rule's text is a stub, and says so.
    rule_text = (
        'alert udp $EXTERNAL_NET any -> $HOME_NET 20002 ( msg:"POLICY-OTHER TRUFFLEHUNTER '
        'TALOS-2025-2290 attack attempt"; soid:65537; reference:cve,2025-62673; )'
    )
    assert _describe_rule_logic({"protocol": "udp", "rule_text": rule_text}) == (
        "The rule inspects UDP traffic. It alerts only when the destination port is 20002. This is a "
        "compiled Snort rule (soid 65537): its real checks are in compiled code that Snort loads, not "
        "in this rule text, so the text shows only part of what it looks for."
    )


def test_rule_logic_words_values_read_earlier_negative_offsets_and_snort_3_stream_size() -> None:
    rule_text = (
        'alert tcp any any -> any any (msg:"x"; flow:to_client,established; stream_size:<16000,to_client; '
        'content:"|00 11|"; byte_jump:2,-17,relative; isdataat:IFDoffset,relative; isdataat:!length;)'
    )
    assert _describe_rule_logic({"protocol": "tcp", "rule_text": rule_text}).endswith(
        "It alerts only when the server has sent less than 16000 bytes so far; the inspected data contains "
        "the bytes 0x00 0x11; the 2 bytes 17 bytes before the end of the previous match, read as a length, "
        "give where the next check starts; there is data `IFDoffset` (a value the rule read earlier) bytes "
        "after the previous match; and the inspected data is at most `length` (a value the rule read "
        "earlier) bytes long."
    )


def test_rule_logic_words_suricata_sticky_buffers_and_starts_and_ends() -> None:
    # 2036220, as Suricata loads it.
    rule_text = (
        'alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"ET INFO Android Device Connectivity Check"; '
        'flow:established,to_server; urilen:13; http.method; content:"GET"; http.uri; content:"/generate_204"; '
        'fast_pattern; endswith; http.host; content:"connectivitycheck.gstatic.com"; http.accept_enc; '
        'content:"gzip"; startswith; endswith; http.header_names; to_lowercase; content:!"|0d 0a|cache";)'
    )
    assert _describe_rule_logic({"protocol": "http", "rule_text": rule_text}).endswith(
        "It alerts only when the URI is 13 bytes long; the HTTP method contains `GET`; the HTTP URI ends "
        "with `/generate_204`; the HTTP Host header contains `connectivitycheck.gstatic.com`; the HTTP "
        "Accept-Encoding header is exactly `gzip`; and the HTTP header names (lowercased) do not contain the "
        "bytes 0x0d 0x0a followed by `cache`."
    )
    rule_text = (
        'alert tls any any -> any any (msg:"x"; content:"|16|"; startswith; tls.random; '
        'content:"|44 4F 57 4E 47 52 44 01|"; endswith; http.uri; content:!".php"; endswith;)'
    )
    assert _describe_rule_logic({"protocol": "tls", "rule_text": rule_text}).endswith(
        "It alerts only when the inspected data starts with the byte 0x16; the TLS random value ends with "
        "the bytes 0x44 0x4f 0x57 0x4e 0x47 0x52 0x44 0x01; and the HTTP URI does not end with `.php`."
    )


def test_rule_logic_words_the_version_a_tls_rule_tests() -> None:
    # 2031491: until 18 Dec 2026 its one check was left out of its words.
    rule_text = (
        'alert tls $HOME_NET any -> $EXTERNAL_NET any (msg:"ET INFO TLSv1.0 Used in Session"; '
        "flow:established,to_server; tls.version:1.0; sid:2031491; rev:2;)"
    )
    assert _describe_rule_logic({"protocol": "tls", "rule_text": rule_text}).endswith(
        "in an established session. It alerts only when the connection's version is TLS 1.0."
    )
    rule_text = 'alert tls any any -> any any (msg:"x"; ssl_version:sslv3,tls1.0,!tls1.2; sid:1;)'
    assert _describe_rule_logic({"protocol": "tls", "rule_text": rule_text}).endswith(
        "It alerts only when the connection's version is SSL 3.0 or TLS 1.0, and not TLS 1.2."
    )


def test_rule_logic_words_buffer_sizes_transforms_and_flowbits() -> None:
    rule_text = (
        'alert dns $HOME_NET any -> any any (msg:"x"; flowbits:isset,ET.dyndns; dns.query; dotprefix; '
        'content:".duckdns.org"; endswith; bsize:>12; flowbits:set,ET.seen; sid:1;)'
    )
    assert _describe_rule_logic({"protocol": "dns", "rule_text": rule_text}).endswith(
        "It alerts only when an earlier rule marked this connection `ET.dyndns`; the DNS query (with a dot "
        "put before it) ends with `.duckdns.org`; and the DNS query (with a dot put before it) is more than "
        "12 bytes long."
    )
    rule_text = 'alert http any any -> any any (msg:"x"; flowbits:isnotset,a|b; http.user_agent; bsize:13; sid:1;)'
    assert _describe_rule_logic({"protocol": "http", "rule_text": rule_text}).endswith(
        "It alerts only when no earlier rule has marked this connection `a` or `b`; and the HTTP User-Agent "
        "is 13 bytes long."
    )


def test_rule_logic_words_snort_buffers_given_an_option() -> None:
    # Until 18 Dec 2026 a buffer with an option was missed: these contents
    # read as in "the inspected data".
    rule_text = (
        'alert http (msg:"x"; flow:to_server,established; http_uri:path; content:"/admin.php",fast_pattern; '
        'http_header:field user-agent; content:"curl"; bufferlen:<20; http_param:"id"; content:"1"; '
        "service:http; sid:3;)"
    )
    assert _describe_rule_logic({"protocol": "", "rule_text": rule_text}).endswith(
        "It alerts only when the HTTP URI path contains `/admin.php`; the HTTP user-agent header contains "
        "`curl`; the HTTP user-agent header is less than 20 bytes long; and the HTTP parameter `id` "
        "contains `1`."
    )


def test_rule_logic_words_rates_dce_rpc_and_protocols() -> None:
    rule_text = (
        "alert tcp any any -> any 445 (msg:\"x\"; flow:established,to_server; "
        "dce_iface:uuid 4B324FC8-1670-01d3-1278-5a47bf6ee188; dce_opnum:\"31\"; "
        "detection_filter:track by_src,count 4,seconds 1; app-layer-protocol:!http; "
        "xbits:isset,ET.x,track ip_dst; sid:4;)"
    )
    assert _describe_rule_logic({"protocol": "tcp", "rule_text": rule_text}).endswith(
        "It alerts only when the destination port is 445; the DCE/RPC interface is "
        "4b324fc8-1670-01d3-1278-5a47bf6ee188; the DCE/RPC operation number is 31; the rule has matched "
        "more than 4 times for the same source address within 1 second; the connection's protocol is not "
        "http; and an earlier rule marked the destination address `ET.x`."
    )


def test_rule_logic_names_any_option_it_has_no_words_for() -> None:
    rule_text = (
        'alert tcp any any -> any any (msg:"x"; content:"a"; future_check:7; flowbits:set,x; '
        r"reference:url,support.microsoft.com/default.aspx?scid=kb\;en-us\;KB837253; sid:1;)"
    )
    text = _describe_rule_logic({"protocol": "tcp", "rule_text": rule_text})
    # A check with no words is named, so the description never reads as if
    # the rule tested less than it does; what is no check (setting a
    # flowbit, an escaped ";" in a reference) is not.
    assert text.endswith(
        "It alerts only when the inspected data contains `a`. It also tests `future_check:7`, which these "
        "words leave out."
    )
