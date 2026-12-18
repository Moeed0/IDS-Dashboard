// The API in src/dashboard_api.py; the shapes are what ids.dashboard_data
// returns (see docs/react-native-port.md).
import { useCallback, useEffect, useRef, useState } from "react";

export type Engine = "snort" | "suricata";
export const ENGINES: Engine[] = ["snort", "suricata"];
export const NAMES: Record<Engine, string> = { snort: "Snort", suricata: "Suricata" };

/**
 * The engines a record from the API has, in the screens' order, with their
 * values. The API gives the engines this machine runs (IDS_ENGINES): Snort,
 * Suricata or both.
 */
export function byEngine<T>(record: Partial<Record<Engine, T>>): [Engine, T][] {
  return ENGINES.flatMap((engine) => {
    const value = record[engine];
    return value === undefined ? [] : [[engine, value] as [Engine, T]];
  });
}

/** "Snort + Suricata", or the one engine's name. */
export function engineNames(engines: Engine[]): string {
  return engines.map((engine) => NAMES[engine]).join(" + ");
}

export interface Options {
  engines: Engine[];
  export_lengths: string[];
  default_export_length: string;
  time_ranges: { label: string; ms: number | null }[];
  page_sizes: number[];
  /** The quick choices for the last N alerts, and the most N may be. */
  last_choices: number[];
  max_last: number;
  /** Where Send sends the chosen alerts (host:port); null while it is off. */
  send_to: string | null;
  /** Minutes between the chart's points. */
  chart_steps: number[];
  default_chart_step: number;
  /** Seconds between the live chart's points. */
  live_step_seconds: number;
  /** One of export_lengths. */
  default_top_rules_length: string;
  time_zone: string;
}

export interface EngineStatus {
  newest_ms: number | null;
  alerts: number;
  oldest_ms: number | null;
  rules: number | null;
  home_net: string | null;
  external_net: string | null;
  unmatched_lab_attackers: string[];
}

/** When the IDS machine was off, [from_ms, to_ms]. */
export type OffPeriod = [number, number];

export interface LastHour {
  start_ms: number;
  end_ms: number;
  /** When the machine was off in the hour. */
  off?: OffPeriod[];
  alerts: Partial<Record<Engine, number>>;
  packets: number;
  both: number;
  snort_only: number;
  suricata_only: number;
}

/** What /rule-pairs gives: the last hour's rule pairs, for the Alert Explorer. */
export interface RulePairs {
  /** null before any alert is stored. */
  start_ms: number | null;
  end_ms: number | null;
  /** A Snort rule and a Suricata rule that fired on one packet, the most packets first. */
  pairs: RulePair[];
}

export interface PairRule {
  gid: number | null;
  sid: number | null;
  rev: number | null;
  message: string;
}

export interface RulePair {
  snort: PairRule;
  suricata: PairRule;
  packets: number;
}

export interface TopRule {
  rule: string;
  gid: number | null;
  sid: number | null;
  rev: number | null;
  message: string;
  alerts: number;
}

export interface LastDay {
  start_ms: number;
  end_ms: number;
  step_ms: number;
  alerts: Partial<Record<Engine, number[]>>;
  /** When the machine was off in the 24 hours. */
  off?: OffPeriod[];
}

export interface TopRules {
  length: string;
  start_ms: number;
  end_ms: number;
  rules: Partial<Record<Engine, TopRule[]>>;
}

export interface OverviewData {
  complete_end_ms: number | null;
  alert_retention: number | null;
  engines: Partial<Record<Engine, EngineStatus>>;
  last_hour: LastHour | null;
  last_day: LastDay | null;
  top_rules: TopRules | null;
}

/** What /live gives: the last minutes' alerts, for the Overview's live chart. */
export interface LiveData {
  checked_ms: number;
  window_ms: number;
  start_ms: number;
  step_ms: number;
  /** Alerts per step from start_ms; each engine's run up to where its alerts are stored. */
  alerts: Partial<Record<Engine, number[]>>;
  /** When the machine was off in the window. */
  off?: OffPeriod[];
}

/** What /status says: whether the IDS stores alerts now. */
export interface Status {
  checked_ms: number;
  /** null when the API cannot see the machine's programs. */
  running: (Partial<Record<Engine, boolean>> & { collector: boolean }) | null;
  /** When the collector last stored alerts. */
  collector_saved_ms: number | null;
  complete_end_ms: number | null;
  alert_retention: number | null;
  engines: Partial<Record<Engine, EngineStatus>>;
  /** Each engine's packets and drops over the last hour; null when its statistics can't be read. */
  capture?: Partial<Record<Engine, Capture | null>>;
  /** The disk the database is on, and what the alerts take, in bytes. */
  storage?: Storage;
  /** The last hourly test alert (scripts/send_test_alert.py); null when none. */
  test_alert?: TestAlert | null;
}

/** One hourly test: a ping out of the capture card, and each engine's
 * alert on it once stored (null when none came in time). */
export interface TestAlert {
  sent_ms: number;
  source: string;
  target: string;
  answered: boolean;
  wait_seconds: number;
  engines: Partial<Record<Engine, { rule: string; time_ms: number; stored_after_s: number } | null>>;
  ok: boolean;
}

export interface AlertRow {
  id: number;
  engine: Engine;
  time_ms: number;
  rule: string;
  gid: number | null;
  sid: number | null;
  rev: number | null;
  message: string;
  class: string | null;
  severity: number;
  protocol: string | null;
  service: string | null;
  /** The application OpenAppID named for the flow (Snort's alerts); null
   * when none. */
  app?: string | null;
  /** What traffic that stays in the lab is ("SSDP (UPnP)", "IGMP",
   * "Broadcast"), from its port, protocol or address; absent otherwise. */
  lan?: string;
  src: string | null;
  dst: string | null;
  /** Its UID: 7 characters from its minute and its number in that minute,
   * which no other alert has. */
  uid?: string;
  /** Its packet: the UID of the packet's first stored alert, the same on
   * every alert on that packet, in every list. */
  packet?: string;
  /** Both engines alerted on its packet. */
  both: boolean;
  /** Who each end is, when something says (ids/device_names.py). */
  src_name?: DeviceName;
  dst_name?: DeviceName;
  /** For a Suricata alert on a TLS or QUIC connection: its program and the
   * service of its site, each name once ("Chromium Browser · YouTube"); for
   * any alert to or from an address a TLS handshake went to, the service of
   * the sites seen there, ending in "?" ("Instagram?"). */
  names?: string;
  /** Where ``names`` came from: the connection's own TLS or QUIC handshake,
   * the name its device looked up in DNS for the server, or the server's
   * address (a site seen there in a TLS handshake, or who owns it). */
  names_source?: NameSource;
}

/** One alert, whole (/alerts/{id}): as the lists show it, the other alerts
 * on its packet, and what the combined JSON gives for that packet. */
export interface AlertDetails {
  alert: AlertRow;
  same_packet: AlertRow[];
  /** Each rule on the packet, by its name in the file ("snort:116:444"). */
  rules?: Record<string, Record<string, unknown>>;
  cves?: Record<string, unknown>;
  attack_techniques?: Record<string, unknown>;
  flows?: Record<string, unknown>;
  packets?: unknown[];
  /** Each alert's record as its engine wrote it, this alert's first. */
  raw?: RawRecord[];
  /** For a Suricata alert on a TLS or QUIC connection: its client
   * fingerprint, the program that is, and its site with the service it
   * belongs to (from the threat-intel database); null otherwise. */
  connection?: {
    fingerprint: string | null;
    program: { name: string; source: string; malware: boolean } | null;
    site: string | null;
    service: string | null;
    /** Named by its server's address: the sites a TLS handshake reached
     * there, which may not be this connection's. */
    by_address?: boolean;
    /** Named by the DNS lookup its device made for the server: the device
     * and when it last looked the name up. */
    by_dns?: { client: string; time_ms: number };
    /** Where the names came from (see AlertRow names_source). */
    source?: NameSource;
    server?: string;
    /** Named by the network that owns the server's address, when no
     * handshake reached it (iptoasn.com). */
    owner?: { name: string; asn: number; country: string | null; description: string };
    /** Which engines named this site for this connection: Suricata from the
     * alert's TLS details, Snort from its record of the connection
     * (extractor). */
    seen_by?: Engine[];
    /** The site Snort recorded for this connection, when it differs from
     * Suricata's, and its service. */
    snort_site?: string;
    snort_service?: string | null;
    /** How the connection is encrypted (the cipher and curve are Snort's). */
    encryption?: { version: string | null; cipher: string | null; curve: string | null };
    /** The server's certificate (TLS 1.2: TLS 1.3 encrypts it). */
    certificate?: { subject: string | null; issuer: string | null };
    /** The client fingerprints worked out again from the connection's
     * Client Hello in Suricata's pcap files (ids/tls_check.py): "same" as
     * the alert's, "differs" (the alert's are suricata_ja4 and
     * suricata_ja3), or "added" (the alert had none, or an incomplete one,
     * suricata_ja4: raised before the Client Hello was all there). */
    packet_check?: {
      result: "same" | "differs" | "added";
      ja4: string;
      ja3: string;
      ja4_r: string;
      ja3_string: string;
      site: string | null;
      suricata_ja4?: string | null;
      suricata_ja3?: string | null;
    };
  } | null;
}

/** One alert's record as Snort or Suricata wrote it (alert_json.txt, eve.json). */
export type NameSource = "TLS" | "DNS" | "IP";

export interface RawRecord {
  id: number;
  engine: Engine;
  uid?: string | null;
  /** "snort_tls": Snort's record of the TLS connection (its extractor),
   * not an alert. */
  source?: string;
  record: unknown;
}

export interface AlertPage {
  total: number;
  /** How many match before "last N" keeps the newest. */
  matching: number;
  page: number;
  pages: number;
  page_size: number;
  rows: AlertRow[];
}

/** What a download or send of the filtered alerts would hold (/export/selection). */
export interface SelectionInfo {
  alerts: Partial<Record<Engine, number>>;
  total: number;
  /** The first and last alert's time; null without alerts. */
  first_ms: number | null;
  last_ms: number | null;
  /** With both engines, where it stops: the latest complete time, or the
   * end chosen (until_ms) when that is earlier; null with one. */
  complete_end_ms: number | null;
  /** The most one file holds. */
  max_alerts: number;
}

/** The protocols, classes, services and apps the stored alerts have
 * (/alerts/values). */
export interface FilterValues {
  protocols: string[];
  classes: string[];
  services: string[];
  apps?: string[];
}

/** What Send says once the LLM PC has taken the file. */
export interface SentSelection {
  sent: true;
  to: string;
  filename: string;
  bytes: number;
  alerts: Partial<Record<Engine, number>>;
  packets: number;
  both_engine_packets: number;
}

export interface Storage {
  disk_free: number;
  disk_total: number;
  database: number;
  archive: number;
  /** The nightly backups, and the database check made before each (when,
   * and the problem found; both null before the first); null when they are off. */
  backups: {
    count: number;
    bytes: number;
    newest_ms: number | null;
    checked_ms: number | null;
    problem: string | null;
  } | null;
}

/** An engine's packets and drops over the last hour (minutes covered). */
export interface Capture {
  packets: number;
  dropped: number;
  minutes: number;
}

/** What /archive gives: the alerts that have left the database. */
export interface ArchiveList {
  zips: { name: string; first_day: string; last_day: string; bytes: number }[];
  days: { name: string; day: string; bytes: number }[];
  /** How long the archive keeps them; left out without an archive. */
  keep_days?: number;
  zip_days?: number;
}

export type Params = Record<string, string | number | undefined>;

/** The API refused the token: the page asks for it again. */
export class Unauthorized extends Error {}

const TOKEN_KEY = "ids-api-token";

export function getToken(): string {
  try {
    return localStorage.getItem(TOKEN_KEY) ?? "";
  } catch {
    return "";
  }
}

let sessionToken = getToken();

export function setToken(token: string): void {
  try {
    localStorage.setItem(TOKEN_KEY, token);
  } catch {
    // Storage can be blocked (private windows); the token then lasts until
    // the page is closed.
  }
  sessionToken = token;
}

export function errorText(reason: unknown): string {
  return reason instanceof Error ? reason.message : String(reason);
}

async function request(path: string, params: Params, signal?: AbortSignal, method = "GET"): Promise<Response> {
  const query = new URLSearchParams();
  for (const [name, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") query.set(name, String(value));
  }
  const text = query.toString();
  let response: Response;
  try {
    response = await fetch(text ? `${path}?${text}` : path, {
      method,
      headers: { Authorization: `Bearer ${sessionToken}` },
      signal,
    });
  } catch (reason) {
    // No answer at all: the browser's own words ("Failed to fetch") say little.
    if (reason instanceof TypeError) throw new Error(`Cannot reach the IDS machine: ${reason.message}`);
    throw reason;
  }
  if (response.status === 401) throw new Unauthorized("Wrong API token");
  if (!response.ok) {
    let message = `The API answered ${response.status}`;
    try {
      message = (await response.json()).error ?? message;
    } catch {
      // Not JSON: keep the status.
    }
    throw new Error(message);
  }
  return response;
}

// The screens' requests normally take well under a second.
const ANSWER_LIMIT_MS = 15_000;

/**
 * The JSON at path. A request without its whole answer in ANSWER_LIMIT_MS
 * is cancelled and fails: the IDS machine or its API is stuck or very slow.
 */
export async function getJson<T>(path: string, params: Params = {}, signal?: AbortSignal): Promise<T> {
  const controller = new AbortController();
  const cancel = () => controller.abort();
  if (signal?.aborted) cancel();
  signal?.addEventListener("abort", cancel);
  let late = false;
  const timer = window.setTimeout(() => {
    late = true;
    controller.abort();
  }, ANSWER_LIMIT_MS);
  try {
    return (await (await request(path, params, controller.signal)).json()) as T;
  } catch (reason) {
    throw late ? new Error("No answer from the IDS machine") : reason;
  } finally {
    window.clearTimeout(timer);
    signal?.removeEventListener("abort", cancel);
  }
}

/** Hands a fetched file to the browser to save. */
export function save(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  // After the browser has taken the file.
  window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

/** Saves one of the archive's files, fetched with the token. */
export async function downloadArchiveFile(name: string): Promise<void> {
  const response = await request(`/archive/${encodeURIComponent(name)}`, {});
  save(await response.blob(), name);
}

/** Saves the combined JSON of the alerts the filters choose; its file name. */
export async function downloadSelection(params: Params): Promise<string> {
  const response = await request("/export/selection/file", params);
  const disposition = response.headers.get("Content-Disposition") ?? "";
  const filename = /filename="([^"]+)"/.exec(disposition)?.[1] ?? "snort_suricata_combined.json";
  save(await response.blob(), filename);
  return filename;
}

/** The combined JSON of the alerts the filters choose, to show on the page
 * without saving it: its file name and text. */
export async function fetchSelection(params: Params): Promise<{ filename: string; text: string }> {
  const response = await request("/export/selection/file", params);
  const disposition = response.headers.get("Content-Disposition") ?? "";
  const filename = /filename="([^"]+)"/.exec(disposition)?.[1] ?? "snort_suricata_combined.json";
  return { filename, text: await response.text() };
}

/** Who an address is: a lab device's given name, or the network that owns
 * an internet address. */
export interface DeviceName {
  name: string;
  kind: "given" | "owner";
}

/** The address alone, from "address:port", "[IPv6]:port" or an address. */
export function bareAddress(endpoint: string | null | undefined): string {
  const text = (endpoint ?? "").trim();
  if (text.startsWith("[")) return text.slice(1, text.indexOf("]") > 0 ? text.indexOf("]") : undefined);
  return text.split(":").length === 2 ? text.split(":")[0] : text;
}

/** Whether an address is on a private network (a lab device), which can be named. */
export function isPrivateAddress(address: string): boolean {
  // A network's broadcast address (x.x.x.255) is no device.
  if (/^\d+\.\d+\.\d+\.255$/.test(address)) return false;
  return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80:|fd|fc)/i.test(address);
}

/** Names the device at an address (an empty name takes it away). */
export async function nameDevice(address: string, name: string): Promise<void> {
  await request("/devices/name", { address, name }, undefined, "POST");
}

/** A rule ticked as a false positive, to turn off in its engine. */
export interface RuleOff {
  engine: Engine;
  gid: number;
  sid: number;
  rule: string;
  message: string;
  added_ms: number;
}

/** The rules ticked as false positives (/rules-off), and how root's
 * ids-rules-off last turned them off (null before it ever ran, or when it
 * isn't installed: sudo deploy/install-rules-off.sh). */
export interface RulesOff {
  enabled: boolean;
  rules: RuleOff[];
  applied: {
    applied_ms: number;
    rules?: { engine: Engine; gid: number; sid: number }[];
    /** "reloaded", "unchanged" or "error: …". */
    engines: Partial<Record<Engine, string>>;
    error?: string;
  } | null;
}

/** A rule ticked (``off``) or unticked, waiting for Apply. */
/** A rule both engines load, on the Rules page (GET /rules). */
export interface ListedRule {
  engine: Engine;
  gid: number;
  sid: number;
  rev: number | null;
  message: string | null;
  protocol: string | null;
  classtype: string | null;
  /** 1 the most severe, as on the alerts. */
  severity: number;
  /** One of Snort's built-in rules (its decoders' and inspectors'). */
  builtin: boolean;
  /** From the start of its name: "ET MALWARE", "MALWARE-CNC", "BUILT-IN". */
  category: string | null;
  /** The CVEs and MITRE ATT&CK techniques it names. */
  cves: string[];
  mitre: string[];
  /** How many stored alerts it has raised. */
  alerts: number;
  /** Not turned off from the dashboard. */
  on: boolean;
}

/** One page of the rules the filters choose (GET /rules). */
export interface RuleListPage {
  enabled: boolean;
  can_turn_off?: boolean;
  error?: string;
  total: number;
  page: number;
  pages: number;
  page_size: number;
  /** Every rule of this machine's engines, and how many are turned off. */
  rules: number;
  off_count: number;
  protocols: { name: string; count: number }[];
  severities: { severity: number; count: number }[];
  categories: { name: string; count: number }[];
  classtypes: { name: string; count: number }[];
  /** How many rules name a CVE, a MITRE technique; have raised alerts or not. */
  linked_counts: { cve: number; mitre: number };
  fired_counts: { yes: number; no: number };
  rows: ListedRule[];
}

export interface RuleChange {
  engine: Engine;
  gid: number;
  sid: number;
  rule: string;
  message: string;
  off: boolean;
}

/** Saves every tick and untick at once, so each engine reloads once; the
 * list after. */
export async function applyRulesOff(changes: RuleChange[]): Promise<RulesOff> {
  const sent = changes.map(({ engine, gid, sid, message, off }) => ({ engine, gid, sid, message, off }));
  return (await (await request("/rules-off/apply", { changes: JSON.stringify(sent) }, undefined, "POST")).json()) as RulesOff;
}

/** The key a rule's change is kept under. */
export const ruleKey = (rule: { engine: Engine; gid: number; sid: number }) => `${rule.engine}:${rule.gid}:${rule.sid}`;

/** Whether a rule is ticked in the saved list. */
export const isTicked = (rule: { engine: Engine; gid: number; sid: number }, data: RulesOff | null) =>
  !!data?.rules.some((other) => ruleKey(other) === ruleKey(rule));

const sameRule = (a: { engine: Engine; gid: number; sid: number }, b: { engine: Engine; gid: number; sid: number }) =>
  a.engine === b.engine && a.gid === b.gid && a.sid === b.sid;

/** Where a rule stands: "off" once its engine took it, "applying" until
 * then, "error" when its engine didn't; and for a rule unticked but still
 * off in its engine, "restoring". */
export function offState(
  rule: { engine: Engine; gid: number; sid: number },
  data: RulesOff,
): "off" | "applying" | "error" | "restoring" | null {
  const ticked = data.rules.some((other) => sameRule(other, rule));
  const applied = data.applied?.rules?.some((other) => sameRule(other, rule)) ?? false;
  const engine = data.applied?.engines?.[rule.engine] ?? "";
  if (ticked && applied) return engine.startsWith("error") ? "error" : "off";
  if (ticked) return data.applied?.error || engine.startsWith("error") ? "error" : "applying";
  return applied ? "restoring" : null;
}

/** Sends the combined JSON of the alerts the filters choose to the LLM PC. */
export async function sendSelection(params: Params): Promise<SentSelection> {
  return (await (await request("/export/selection/send", params, undefined, "POST")).json()) as SentSelection;
}

/** One device's client fingerprint (/tls-fingerprints). */
/** A device and JA4 a Client Hello in Suricata's pcap files gave that
 * Suricata recorded none of. */
export interface PacketOnlyFingerprint {
  device: string;
  ja4: string;
  last_seen_ms: number;
  connections: number;
  site: string | null;
}

export interface TlsFingerprint {
  /** Who the device is, when it has been named. */
  device_name?: DeviceName;
  device: string;
  /** The JA4, or ja3:<hash> when Suricata gave none. */
  fingerprint: string;
  ja4: string | null;
  protocols: string[];
  first_seen_ms: number;
  last_seen_ms: number;
  connections: number;
  /** The newest first. */
  sites: string[];
  ja3: string[];
  ja3s: string[];
  alpn: string[];
  /** The program a person named it as. */
  app: string | null;
  note: string | null;
  /** How many devices used it. */
  devices: number;
  /** How many of the device's Client Hellos read from Suricata's pcap
   * files (the flows it alerted on) gave this JA4: a check of Suricata's. */
  checked?: number;
  /** The program the threat-intel database knows it as (FoxIO's JA4+
   * mapping, or abuse.ch's list of malware JA3s); null when neither lists it. */
  known_app: { name: string; source: string; malware: boolean } | null;
  /** Its sites under the service each belongs to, each service once; the
   * sites of no known service last, with a null name. */
  services: { name: string | null; sites: string[] }[];
  /** The names of the other fingerprints with the same last part of the
   * JA4 (its TLS extensions and signature algorithms): made by the same TLS
   * library, by another program or with other ciphers. */
  same_library?: string[];
  /** Why its name may be wrong (ids/tls_fingerprints.py name_doubts). */
  name_doubts?: string[];
}

/** A lab device the Devices page offers (/device), the most alerts first. */
export interface DeviceChoice {
  address: string;
  /** Its alerts over the window, from it and to it. */
  alerts: number;
  name?: DeviceName;
}

/** A rule that alerted on a device: how many of its alerts were from the
 * device and how many to it. */
export interface DeviceRule {
  engine: Engine;
  rule: string;
  gid: number | null;
  sid: number | null;
  rev: number | null;
  message: string;
  alerts: number;
  from: number;
  to: number;
  /** When its newest alert was. */
  last_ms: number;
}

/** All about one device over the window (/device?address=). */
export interface DeviceData {
  address: string;
  name?: DeviceName;
  totals: Partial<Record<Engine, { alerts: number; from: number; to: number }>>;
  first_ms: number | null;
  last_ms: number | null;
  /** The most alerts first (at most 100). */
  rules: DeviceRule[];
  chart: { start_ms: number; step_ms: number; alerts: Partial<Record<Engine, number[]>>; off: OffPeriod[] };
  /** The other ends of its alerts, every one, the most first. */
  peers: { address: string; alerts: number; name?: DeviceName }[];
  /** As Snort's OpenAppID named its connections, the most alerts first,
   * each with when its newest alert was and in how many minutes it had one. */
  apps: { name: string; alerts: number; last_ms: number; minutes?: number }[];
  /** For each program its TLS fingerprints name, the minutes in the window
   * it opened a connection in (kept since 14 Dec 2026). */
  app_minutes?: Record<string, number>;
  /** For each program its TLS fingerprints name, the connections it opened
   * in the window, when known (counted since 16 Dec 2026): a program used
   * before then in the window is left out. */
  app_connections?: Record<string, number>;
  /** The services whose sites (SNI) it reached in the window, each once,
   * with when it last reached one of them, the newest first. */
  services: DeviceService[];
  /** The TLS fingerprints it used in the window, the newest first. */
  fingerprints: TlsFingerprint[];
}

export interface DeviceService {
  /** The service's name, or for sites of no known service their domain
   * ("meezanbank.com"). */
  name: string;
  last_ms: number;
  /** The minutes in the window it reached one of its sites in; null when
   * not known (before the collector kept them, 17 Dec 2026). */
  minutes?: number | null;
  /** A domain of sites of no known service, those sites in `sites`. */
  domain?: boolean;
  sites?: string[];
}

export interface DevicePage {
  length: string;
  start_ms: number;
  end_ms: number;
  devices: DeviceChoice[];
  device: DeviceData | null;
}

/** What useApi gives. */
export interface Fetched<T> {
  data: T | null;
  /** Why the latest request failed; "" when it did not. */
  error: string;
  /** When data came, by this browser's clock. */
  receivedMs: number | null;
}

/**
 * One endpoint's data, fetched again whenever the parameters change and,
 * with refreshMs, every refreshMs while the page is shown and when it is
 * shown again: a tab in the background or a minimised window asks for
 * nothing (until 17 Dec 2026 it asked every 5 to 30 s). The last data stays
 * on screen until the next answer arrives. No request is sent while one
 * waits for its answer, so one that gets none fails (getJson's time limit)
 * instead of being replaced unnoticed.
 */
export function useApi<T>(
  path: string,
  params: Params,
  onUnauthorized: () => void,
  refreshMs = 0,
): Fetched<T> {
  const [state, setState] = useState<Fetched<T>>({ data: null, error: "", receivedMs: null });
  const key = `${path}?${JSON.stringify(params)}`;
  const latest = useRef({ params, onUnauthorized });
  latest.current = { params, onUnauthorized };

  useEffect(() => {
    const controller = new AbortController();
    let waiting = false;
    const load = () => {
      if (waiting) return;
      waiting = true;
      getJson<T>(path, latest.current.params, controller.signal)
        .then((data) => setState({ data, error: "", receivedMs: Date.now() }))
        .catch((reason: unknown) => {
          if (reason instanceof Unauthorized) latest.current.onUnauthorized();
          else if (!controller.signal.aborted) setState((previous) => ({ ...previous, error: errorText(reason) }));
        })
        .finally(() => {
          waiting = false;
        });
    };
    // Nothing is asked for while the page is hidden: catch up once it is shown.
    const onShow = () => {
      if (document.visibilityState === "visible") load();
    };
    const refresh = () => {
      if (document.visibilityState !== "hidden") load();
    };
    load();
    const timer = refreshMs ? window.setInterval(refresh, refreshMs) : undefined;
    if (refreshMs) document.addEventListener("visibilitychange", onShow);
    return () => {
      controller.abort();
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", onShow);
    };
  }, [key, path, refreshMs]);

  return state;
}

/** This browser's clock, read again every second, so that "… ago" times count on. */
export function useNow(): number {
  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  return now;
}

/**
 * The IDS machine's clock at browser time now: when its latest answer (a
 * status, the live chart) was made plus the time since it came, by this
 * browser's clock (so the two clocks need not agree). It keeps counting
 * when no answer comes. Null before the first answer.
 */
export function machineTime({ data, receivedMs }: Fetched<{ checked_ms: number }>, now: number): number | null {
  return data && receivedMs !== null ? data.checked_ms + (now - receivedMs) : null;
}

/** Which programs run, while the latest status request got its answer; null when that is not known. */
export function runningNow({ data, error }: Fetched<Status>): Status["running"] {
  return data && !error ? data.running : null;
}

export const count = (value: number) => value.toLocaleString("en-US");

/** A rule as gid:sid:rev, the way Snort names rules (the alert search finds it so); gid:sid without a revision. */
export function ruleName({ gid, sid, rev }: { gid: number | null; sid: number | null; rev: number | null }): string {
  return `${gid ?? ""}:${sid ?? ""}${rev === null ? "" : `:${rev}`}`;
}

/**
 * A choice this browser remembers (the chart's size, its step), kept only
 * while it is one of the allowed values.
 */
export function useRemembered<T extends string | number | boolean>(
  key: string,
  initial: T,
  allowed?: readonly T[],
): [T, (value: T) => void] {
  const [value, setValue] = useState<T>(() => {
    try {
      const stored = localStorage.getItem(key);
      if (stored !== null) {
        const parsed = JSON.parse(stored) as T;
        if (typeof parsed === typeof initial && (!allowed || allowed.includes(parsed))) return parsed;
      }
    } catch {
      // Storage can be blocked, or hold something else.
    }
    return initial;
  });
  // The same function on every render, so an effect or callback that uses
  // it does not run again each time the page draws.
  const remember = useCallback(
    (next: T) => {
      setValue(next);
      try {
        localStorage.setItem(key, JSON.stringify(next));
      } catch {
        // Then the choice lasts until the page is closed.
      }
    },
    [key],
  );
  return [value, remember];
}
