import { describe, expect, it } from "vitest";
import type { DeviceData, DevicePage, TlsFingerprint } from "./api";
import { chartTicks, deviceApps, deviceExport, deviceServices, duration, fingerprintPrograms, rangeFor } from "./Devices";

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const RANGES = [
  { label: "Last 5 minutes", ms: 5 * MINUTE },
  { label: "Last hour", ms: HOUR },
  { label: "Last 24 hours", ms: 24 * HOUR },
  { label: "Last 7 days", ms: 7 * 24 * HOUR },
  { label: "All stored", ms: null },
];

function fingerprint(
  app: string | null,
  known: string | null,
  services: (string | null)[],
  connections: number,
  lastSeen = 0,
): TlsFingerprint {
  return {
    device: "192.168.50.165",
    fingerprint: `t13d_${app ?? known ?? "none"}`,
    ja4: null,
    protocols: ["tls"],
    first_seen_ms: 0,
    last_seen_ms: lastSeen,
    connections,
    sites: [],
    ja3: [],
    ja3s: [],
    alpn: [],
    app,
    note: null,
    devices: 1,
    known_app: known ? { name: known, source: "FoxIO", malware: false } : null,
    services: services.map((name) => ({ name, sites: ["a.example"] })),
  };
}

describe("the Devices page", () => {
  it("downloads and sends its device's alerts over the time it shows", () => {
    const page = { length: "1 day", start_ms: 1_000, end_ms: 86_401_000, devices: [], device: null } as DevicePage;

    expect(deviceExport(page)).toBeNull();
    expect(deviceExport({ ...page, device: { address: "192.168.50.165" } as DeviceData })).toEqual({
      address: "192.168.50.165",
      since_ms: 1_000,
      until_ms: 86_401_000,
    });
  });

  it("opens the Alert Explorer on the same time, else the shortest that holds it", () => {
    expect(rangeFor(HOUR, RANGES)).toBe("Last hour");
    expect(rangeFor(3 * HOUR, RANGES)).toBe("Last 24 hours");
    expect(rangeFor(7 * 24 * HOUR, RANGES)).toBe("Last 7 days");
    expect(rangeFor(30 * 24 * HOUR, RANGES)).toBe("");
  });

  it("labels the chart every few minutes, hours or days", () => {
    expect(chartTicks(5 * MINUTE).every).toBe(2 * MINUTE);
    expect(chartTicks(24 * HOUR).every).toBe(3 * HOUR);
    expect(chartTicks(7 * 24 * HOUR).every).toBe(24 * HOUR);
  });

  it("spaces the chart's labels out on a narrow chart", () => {
    // A day on 160 px: 8 labels 20 px apart would run together; 2, 80 px apart, don't.
    expect(chartTicks(24 * HOUR, 160).every).toBe(12 * HOUR);
    expect(chartTicks(24 * HOUR, 600).every).toBe(3 * HOUR);
    expect(chartTicks(HOUR, 200).every).toBe(20 * MINUTE);
  });

  it("writes how long an app was in use in minutes, else hours and minutes", () => {
    expect(duration(1)).toBe("1 min");
    expect(duration(45)).toBe("45 min");
    expect(duration(60)).toBe("1 h");
    expect(duration(125)).toBe("2 h 5 min");
  });

  it("gives each program its connections in the time, each with when one of its fingerprints was last used", () => {
    const device = {
      fingerprints: [
        fingerprint("Chrome", null, ["Google", "YouTube", null], 100, 3_000),
        fingerprint(null, "Chrome", ["Google"], 20, 9_000),
        fingerprint(null, "Facebook app", ["Facebook app", "Facebook"], 5, 5_000),
        fingerprint(null, null, ["WhatsApp"], 7, 1_000),
      ],
      // Not the fingerprints' connections since recording started; none known for Facebook app.
      app_connections: { Chrome: 37 } as Record<string, number>,
    } as DeviceData;

    expect(fingerprintPrograms(device)).toEqual([
      { name: "Chrome", by: "TLS", protocols: ["TLS"], count: 37, last_ms: 9_000, minutes: null },
      { name: "Facebook app", by: "TLS", protocols: ["TLS"], count: null, last_ms: 5_000, minutes: null },
    ]);
  });

  it("gives each program the minutes it was in use, as the API counted them", () => {
    const device = {
      fingerprints: [fingerprint("Chrome", null, [], 100, 3_000), fingerprint(null, "Chrome", [], 20, 9_000)],
      app_minutes: { Chrome: 42 } as Record<string, number>,
      app_connections: { Chrome: 80 } as Record<string, number>,
    } as DeviceData;

    expect(fingerprintPrograms(device)).toEqual([{ name: "Chrome", by: "TLS", protocols: ["TLS"], count: 80, last_ms: 9_000, minutes: 42 }]);
  });

  it("tags each program with the protocols its fingerprints were seen on, TLS first", () => {
    const device = {
      fingerprints: [
        { ...fingerprint(null, "Instagram (QUIC)", [], 98, 4_000), protocols: ["quic"] },
        { ...fingerprint("Chrome", null, [], 20, 3_000), protocols: ["quic"] },
        fingerprint("Chrome", null, [], 100, 2_000),
      ],
    } as DeviceData;

    expect(fingerprintPrograms(device).map((app) => [app.name, app.protocols])).toEqual([
      ["Instagram (QUIC)", ["QUIC"]],
      ["Chrome", ["TLS", "QUIC"]],
    ]);
  });

  it("lists the services it reached in the time, but not one named like its programs", () => {
    const device = {
      fingerprints: [fingerprint(null, "Facebook app", [], 5, 5_000)],
      services: [
        { name: "Google", last_ms: 9_000, minutes: 12 },
        { name: "Facebook app", last_ms: 6_000 },
        { name: "Facebook", last_ms: 5_000, minutes: null },
        // Sites of no known service, under their domain.
        { name: "meezanbank.com", last_ms: 4_000, minutes: 1, domain: true, sites: ["digitalapp.meezanbank.com"] },
      ],
    } as DeviceData;

    // Each with how long it was in use, as the API counted it.
    expect(deviceServices(device)).toEqual([
      { name: "Google", last_ms: 9_000, minutes: 12 },
      { name: "Facebook", last_ms: 5_000, minutes: null },
      { name: "meezanbank.com", last_ms: 4_000, minutes: 1, domain: true, sites: ["digitalapp.meezanbank.com"] },
    ]);
    // An API from before it gave services: none.
    expect(deviceServices({ fingerprints: [] } as unknown as DeviceData)).toEqual([]);
  });

  it("lists Snort's App ID names and the TLS programs together, each tagged with which, the newest first", () => {
    const device = {
      apps: [
        { name: "ICMP", alerts: 117, last_ms: 2_000, minutes: 30 },
        { name: "Facebook", alerts: 19, last_ms: 8_000 },
      ],
      fingerprints: [fingerprint("Facebook app", null, [], 227, 8_000), fingerprint(null, "Chrome", [], 4, 5_000)],
      app_connections: { "Facebook app": 12 } as Record<string, number>,
    } as DeviceData;

    expect(deviceApps(device)).toEqual([
      { name: "Facebook", by: "Snort", protocols: [], count: 19, last_ms: 8_000, minutes: null },
      { name: "Facebook app", by: "TLS", protocols: ["TLS"], count: 12, last_ms: 8_000, minutes: null },
      { name: "Chrome", by: "TLS", protocols: ["TLS"], count: null, last_ms: 5_000, minutes: null },
      { name: "ICMP", by: "Snort", protocols: [], count: 117, last_ms: 2_000, minutes: 30 },
    ]);
  });
});
