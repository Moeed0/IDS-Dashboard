import { describe, expect, it } from "vitest";
import type { DeviceData, TlsFingerprint } from "./api";
import { chartTicks, fingerprintApps, rangeFor } from "./Devices";

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const RANGES = [
  { label: "Last 5 minutes", ms: 5 * MINUTE },
  { label: "Last hour", ms: HOUR },
  { label: "Last 24 hours", ms: 24 * HOUR },
  { label: "Last 7 days", ms: 7 * 24 * HOUR },
  { label: "All stored", ms: null },
];

function fingerprint(app: string | null, known: string | null, services: (string | null)[], connections: number): TlsFingerprint {
  return {
    device: "192.168.50.165",
    fingerprint: `t13d_${app ?? known ?? "none"}`,
    ja4: null,
    protocols: ["tls"],
    first_seen_ms: 0,
    last_seen_ms: 0,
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

  it("counts each program's connections, and names each service once without a count", () => {
    const device = {
      fingerprints: [
        fingerprint("Chrome", null, ["Google", "YouTube", null], 100),
        fingerprint(null, "Chrome", ["Google"], 20),
        fingerprint(null, "Facebook app", ["Facebook app", "Facebook"], 5),
        fingerprint(null, null, ["WhatsApp"], 7),
      ],
    } as DeviceData;

    expect(fingerprintApps(device)).toEqual({
      programs: [
        { name: "Chrome", connections: 120 },
        { name: "Facebook app", connections: 5 },
      ],
      services: ["Facebook", "Google", "WhatsApp", "YouTube"],
    });
  });
});
