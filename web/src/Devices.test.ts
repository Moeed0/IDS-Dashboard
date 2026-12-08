import { describe, expect, it } from "vitest";
import type { DeviceData, TlsFingerprint } from "./api";
import { chartTicks, deviceApps, deviceServices, fingerprintPrograms, rangeFor } from "./Devices";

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

  it("counts each program's connections, each with when one of its fingerprints was last used", () => {
    const device = {
      fingerprints: [
        fingerprint("Chrome", null, ["Google", "YouTube", null], 100, 3_000),
        fingerprint(null, "Chrome", ["Google"], 20, 9_000),
        fingerprint(null, "Facebook app", ["Facebook app", "Facebook"], 5, 5_000),
        fingerprint(null, null, ["WhatsApp"], 7, 1_000),
      ],
    } as DeviceData;

    expect(fingerprintPrograms(device)).toEqual([
      { name: "Chrome", by: "TLS", count: 120, last_ms: 9_000 },
      { name: "Facebook app", by: "TLS", count: 5, last_ms: 5_000 },
    ]);
  });

  it("lists the services it reached in the time, but not one named like its programs", () => {
    const device = {
      fingerprints: [fingerprint(null, "Facebook app", [], 5, 5_000)],
      services: [
        { name: "Google", last_ms: 9_000 },
        { name: "Facebook app", last_ms: 6_000 },
        { name: "Facebook", last_ms: 5_000 },
      ],
    } as DeviceData;

    expect(deviceServices(device)).toEqual([
      { name: "Google", last_ms: 9_000 },
      { name: "Facebook", last_ms: 5_000 },
    ]);
    // An API from before it gave services: none.
    expect(deviceServices({ fingerprints: [] } as unknown as DeviceData)).toEqual([]);
  });

  it("lists Snort's App ID names and the TLS programs together, each tagged with which, the newest first", () => {
    const device = {
      apps: [
        { name: "ICMP", alerts: 117, last_ms: 2_000 },
        { name: "Facebook", alerts: 19, last_ms: 8_000 },
      ],
      fingerprints: [fingerprint("Facebook app", null, [], 227, 8_000), fingerprint(null, "Chrome", [], 4, 5_000)],
    } as DeviceData;

    expect(deviceApps(device)).toEqual([
      { name: "Facebook", by: "Snort", count: 19, last_ms: 8_000 },
      { name: "Facebook app", by: "TLS", count: 227, last_ms: 8_000 },
      { name: "Chrome", by: "TLS", count: 4, last_ms: 5_000 },
      { name: "ICMP", by: "Snort", count: 117, last_ms: 2_000 },
    ]);
  });
});
