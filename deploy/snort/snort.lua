---------------------------------------------------------------------------
-- Snort++ configuration
---------------------------------------------------------------------------

-- there are over 200 modules available to tune your policy.
-- many can be used with defaults w/o any explicit configuration.
-- use this conf as a template for your specific configuration.

-- 1. configure defaults
-- 2. configure inspection
-- 3. configure bindings
-- 4. configure performance
-- 5. configure detection
-- 6. configure filters
-- 7. configure outputs
-- 8. configure tweaks

---------------------------------------------------------------------------
-- 1. configure defaults
---------------------------------------------------------------------------

-- HOME_NET and EXTERNAL_NET must be set now
-- setup the network addresses you are protecting
HOME_NET = 'any'

-- set up the external network addresses.
-- (leave as "any" in most situations)
EXTERNAL_NET = 'any'

include 'snort_defaults.lua'

-- Official Snort Registered Ruleset
-- This lab's registered rules; on another machine, where the README unpacks
-- them: /usr/local/etc/snort/registered/rules
RULE_PATH = '/usr/local/etc/snort/registered/rules'
-- snort_defaults.lua copied its own RULE_PATH ('../rules') into
-- default_variables, which the ips rules below read: this one replaces it.
default_variables.paths.RULE_PATH = RULE_PATH

---------------------------------------------------------------------------
-- 2. configure inspection
---------------------------------------------------------------------------

-- mod = { } uses internal defaults
-- you can see them with snort --help-module mod

-- mod = default_mod uses external defaults
-- you can see them in snort_defaults.lua

-- the following are quite capable with defaults:

stream = { }
stream_ip = { }
stream_icmp = { }
stream_tcp = { }
stream_udp = { }
stream_user = { }
stream_file = { }

arp_spoof = { }
back_orifice = { }
dns = { }
imap = { }
netflow = {}
normalizer = { }
pop = { }
rpc_decode = { }
sip = { }
socks = { }
ssh = { }
ssl = { }
telnet = { }

cip = { }
dnp3 = { }
iec104 = { }
mms = { }
modbus = { }
opcua = { }
s7commplus = { }

dce_smb = { }
dce_tcp = { }
dce_udp = { }
dce_http_proxy = { }
dce_http_server = { }

-- see snort_defaults.lua for default_*
gtp_inspect = default_gtp
port_scan = default_med_port_scan
smtp = default_smtp

ftp_server = default_ftp_server
ftp_client = { }
ftp_data = { }

http_inspect = { }
http2_inspect = { }

-- see file_magic.rules for file id rules
file_inspect = { rules_file = 'file_magic.rules' }
file_policy = { }

js_norm = default_js_norm

-- the following require additional configuration to be fully effective:

appid =
{
    -- appid requires this to use appids in rules
    -- Talos's free OpenAppID detectors (the odp folder in it), which
    -- deploy/update-rules.sh installs: they name each flow's application,
    -- for the app-detect rules and the alerts' app_id.
    app_detector_dir = '/usr/local/lib/openappid'
}

--[[
reputation =
{
    -- configure one or both of these, then uncomment reputation
    -- (see also related path vars at the top of snort_defaults.lua)

    --blacklist = 'blacklist file name with ip lists'
    --whitelist = 'whitelist file name with ip lists'
}
--]]

---------------------------------------------------------------------------
-- 3. configure bindings
---------------------------------------------------------------------------

wizard = default_wizard

binder =
{
    -- port bindings required for protocols without wizard support
    { when = { proto = 'udp', ports = '53', role='server' },  use = { type = 'dns' } },
    { when = { proto = 'tcp', ports = '53', role='server' },  use = { type = 'dns' } },
    { when = { proto = 'tcp', ports = '111', role='server' }, use = { type = 'rpc_decode' } },
    { when = { proto = 'tcp', ports = '502', role='server' }, use = { type = 'modbus' } },
    { when = { proto = 'tcp', ports = '2123 2152 3386', role='server' }, use = { type = 'gtp_inspect' } },
    { when = { proto = 'tcp', ports = '2404', role='server' }, use = { type = 'iec104' } },
    { when = { proto = 'udp', ports = '2222', role = 'server' }, use = { type = 'cip' } },
    { when = { proto = 'tcp', ports = '4840', role = 'server' }, use = { type = 'opcua' } },
    { when = { proto = 'tcp', ports = '44818', role = 'server' }, use = { type = 'cip' } },

    { when = { proto = 'tcp', service = 'dcerpc' },  use = { type = 'dce_tcp' } },
    { when = { proto = 'udp', service = 'dcerpc' },  use = { type = 'dce_udp' } },
    { when = { proto = 'udp', service = 'netflow' }, use = { type = 'netflow' } },

    { when = { service = 'netbios-ssn' },      use = { type = 'dce_smb' } },
    { when = { service = 'dce_http_server' },  use = { type = 'dce_http_server' } },
    { when = { service = 'dce_http_proxy' },   use = { type = 'dce_http_proxy' } },

    { when = { service = 'cip' },              use = { type = 'cip' } },
    { when = { service = 'dnp3' },             use = { type = 'dnp3' } },
    { when = { service = 'dns' },              use = { type = 'dns' } },
    { when = { service = 'ftp' },              use = { type = 'ftp_server' } },
    { when = { service = 'ftp-data' },         use = { type = 'ftp_data' } },
    { when = { service = 'gtp' },              use = { type = 'gtp_inspect' } },
    { when = { service = 'imap' },             use = { type = 'imap' } },
    { when = { service = 'http' },             use = { type = 'http_inspect' } },
    { when = { service = 'http2' },            use = { type = 'http2_inspect' } },
    { when = { service = 'iec104' },           use = { type = 'iec104' } },
    { when = { service = 'mms' },              use = { type = 'mms' } },
    { when = { service = 'modbus' },           use = { type = 'modbus' } },
    { when = { service = 'opcua' },            use = { type = 'opcua' } },
    { when = { service = 'pop3' },             use = { type = 'pop' } },
    { when = { service = 'ssh' },              use = { type = 'ssh' } },
    { when = { service = 'sip' },              use = { type = 'sip' } },
    { when = { service = 'smtp' },             use = { type = 'smtp' } },
    { when = { service = 'socks' },            use = { type = 'socks' } },
    { when = { service = 'ssl' },              use = { type = 'ssl' } },
    { when = { service = 'sunrpc' },           use = { type = 'rpc_decode' } },
    { when = { service = 's7commplus' },       use = { type = 's7commplus' } },
    { when = { service = 'telnet' },           use = { type = 'telnet' } },

    { use = { type = 'wizard' } }
}

---------------------------------------------------------------------------
-- 4. configure performance
---------------------------------------------------------------------------

-- use latency to monitor / enforce packet and rule thresholds
--latency = { }

-- use these to capture perf data for analysis and tuning
--profiler = { }
perf_monitor = { base = true, packets = 0, seconds = 60, output = "file", format = "csv" }

---------------------------------------------------------------------------
-- 5. configure detection
---------------------------------------------------------------------------

references = default_references
classifications = default_classifications

ips =
{
    -- use this to enable decoder and inspector alerts
    -- Enabled for the most alerts: decoder, stream and inspector events
    -- (GIDs other than 1), like Suricata's own decoder/stream event rules.
    enable_builtin_rules = true,

    -- use include for rules files; be sure to set your path
    -- note that rules files can include other rules files
    -- (see also related path vars at the top of snort_defaults.lua)

    -- so_rules: Talos's shared-object rules from the same package. Their
    -- texts are here; the compiled rules are in /usr/local/lib/snort/so_rules
    -- (deploy/update-rules.sh copies them there), which Snort must be started
    -- with: --plugin-path /usr/local/lib/snort/so_rules. A $VARIABLE can't
    -- name the folder: they come from snort_defaults.lua.
    -- local.rules: the basic rules Snort and Suricata share
    -- (deploy/rules/local.rules, installed by deploy/install-local-rules.sh).
    rules = [[
        include $RULE_PATH/includes.rules
        include /usr/local/etc/snort/registered/so_rules/includes.rules
        include /usr/local/etc/snort/local.rules
    ]],
    variables = default_variables
}

-- use these to configure additional rule actions
-- react = { }
-- reject = { }

-- use this to enable payload injection utility
-- payload_injector = { }

---------------------------------------------------------------------------
-- 6. configure filters
---------------------------------------------------------------------------

-- below are examples of filters
-- each table is a list of records

--[[
suppress =
{
    -- don't want to any of see these
    { gid = 1, sid = 1 },

    -- don't want to see anything for a given host
    { track = 'by_dst', ip = '1.2.3.4' }

    -- don't want to see these for a given host
    { gid = 1, sid = 2, track = 'by_dst', ip = '1.2.3.4' },
}
--]]

-- Every rule on, for the most alerts. From 26 to 27 Nov 2026, 112:1
-- (arp_spoof) unicast ARP request and 1:1384 OS-WINDOWS Microsoft Windows
-- UPnP malformed advertisement were suppressed here; they are on again (the
-- user's word), to be turned off from the dashboard's Top rules if wanted.
suppress =
{
}

-- The rules ticked as false positives in the dashboard (its Overview, Top
-- rules): deploy/rules-off/ids-rules-off.py writes them to this file, as
-- root, and reloads Snort. Without the file, none.
local ticked = loadfile('/usr/local/etc/snort/suppress_dashboard.lua')
if ticked then
    for _, rule in ipairs(ticked()) do
        table.insert(suppress, { gid = rule.gid, sid = rule.sid })
    end
end

--[[
event_filter =
{
    -- reduce the number of events logged for some rules
    { gid = 1, sid = 1, type = 'limit', track = 'by_src', count = 2, seconds = 10 },
    { gid = 1, sid = 2, type = 'both',  track = 'by_dst', count = 5, seconds = 60 },
}
--]]

--[[
rate_filter =
{
    -- alert on connection attempts from clients in SOME_NET
    { gid = 135, sid = 1, track = 'by_src', count = 5, seconds = 1,
      new_action = 'alert', timeout = 4, apply_to = '[$SOME_NET]' },

    -- alert on connections to servers over threshold
    { gid = 135, sid = 2, track = 'by_dst', count = 29, seconds = 3,
      new_action = 'alert', timeout = 1 },
}
--]]

---------------------------------------------------------------------------
-- 7. configure outputs
---------------------------------------------------------------------------

-- event logging
-- you can enable with defaults from the command line with -A <alert_type>
-- uncomment below to set non-default configs
--alert_csv = { }
-- b64_data: the packet's payload (Base64), which the dashboard shows as
-- text, as Suricata's payload_printable (added 12 Nov 2026).
alert_json =
{
    file = true,
    fields = 'timestamp pkt_num proto pkt_gen pkt_len dir src_addr src_port dst_addr dst_port iface msg rule gid sid rev action class priority service app_id icmp_type icmp_code icmp_id icmp_seq tcp_flags tcp_seq tcp_ack tcp_win udp_len ip_id ip_len ttl tos eth_src eth_dst eth_type vlan flowstart_time server_pkts server_bytes client_pkts client_bytes b64_data'
}

-- Snort's own record of each TLS connection (its extractor, 26 Nov 2026):
-- the site the client asked for (SNI), the TLS version, cipher and curve,
-- and the certificate's subject and issuer (TLS 1.2: TLS 1.3 encrypts the
-- certificate). One JSON line per connection in
-- /var/log/snort/extractor_tls.json, which the collector stores
-- so that the dashboard checks each alert's site against Suricata's
-- (src/ids/snort_tls.py). std_connector with buffer_size 0 writes each line
-- as it comes and adds to the file when Snort restarts (file_connector
-- held its lines back 8 KB at a time and emptied the file on starting).
-- No QUIC: this Snort has no QUIC inspector, so QUIC is Suricata's alone.
-- Since 17 Dec 2026 it also records every connection when it ends (conn,
-- with Snort's default fields: protocol, service, how it ended, packets
-- and bytes each way): Snort's own way of seeing normal traffic, which
-- raises no alert. The extractor writes to one place, so these lines are
-- in the same file; the collector skips them (src/ids/snort_tls.py).
std_connector =
{
    { connector = 'tls_log', direction = 'transmit', redirect = 'extractor_tls.json', buffer_size = 0 },
}
extractor =
{
    formatting = 'json',
    connector = 'tls_log',
    time = 'unix_us',
    protocols =
    {
        {
            service = 'ssl',
            on_events = 'tls_metadata_event',
            fields = 'ts, id.orig_h, id.orig_p, id.resp_h, id.resp_p, version, server_name, subject, issuer, cipher, curve',
        },
        {
            service = 'conn',
            on_events = 'eof',
            fields = default_extractor_common_fields .. default_extractor_conn_fields,
        },
    }
}

--alert_fast = { }
--alert_full = { }
--alert_sfsocket = { }
--alert_syslog = { }
--unified2 = { }

-- packet logging
-- you can enable with defaults from the command line with -L <log_type>
--log_codecs = { }
--log_hext = { }
--log_pcap = { }

-- additional logs
--packet_capture = { }
--file_log = { }

---------------------------------------------------------------------------
-- 8. configure tweaks
---------------------------------------------------------------------------

if ( tweaks ~= nil ) then
    include(tweaks .. '.lua')
end
