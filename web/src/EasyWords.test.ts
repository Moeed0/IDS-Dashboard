import { describe, expect, it } from "vitest";
import { easyWords, endWords } from "./EasyWords";
import type { AlertRow } from "./api";

function alert(changes: Partial<AlertRow>): AlertRow {
  return {
    id: 1, packet: "p", uid: "u", engine: "suricata", time_ms: 0, rule: "1:1:1", gid: 1, sid: 1, rev: 1,
    message: "", class: null, severity: 3, protocol: null, service: null, src: null, dst: null, both: false,
    ...changes,
  };
}

describe("endWords", () => {
  it("names each end the way a person would", () => {
    expect(endWords("192.168.50.1:53", { name: "Archer router", kind: "given" })).toBe("Archer router (192.168.50.1)");
    expect(endWords("255.255.255.255:29810")).toBe("every device on the network (broadcast to 255.255.255.255)");
    expect(endWords("192.168.50.255:20002")).toBe("every device on the network (broadcast to 192.168.50.255)");
    expect(endWords("239.255.255.250:1900")).toBe("the devices on the network that listen to 239.255.255.250 (multicast)");
    expect(endWords("[ff02::c]:1900")).toBe("the devices on the network that listen to ff02::c (multicast)");
    expect(endWords("192.168.50.77:5353")).toBe("a device on your network (192.168.50.77)");
    expect(endWords("142.250.181.14:443", { name: "Google", kind: "owner" })).toBe("a server run by Google (142.250.181.14)");
    expect(endWords("45.57.40.1:443")).toBe("a server on the internet (45.57.40.1)");
    expect(endWords(null)).toBe("an unknown address");
  });
});

describe("easyWords", () => {
  it("tells a rule-file alert on the switch's broadcast in a few sentences", () => {
    // Suricata 2009208 on the TP-Link switch's broadcast (1 Dec 2026).
    expect(
      easyWords({
        alert: alert({
          src: "192.168.50.2:44847", src_name: { name: "TP-Link switch", kind: "given" }, dst: "255.255.255.255:29810",
          protocol: "UDP", lan: "Broadcast", class: "A Network Trojan was detected", severity: 1, both: true,
          message: "ET MALWARE Possible Downadup/Conficker-C P2P encrypted traffic UDP Ping Packet (bit value 16)",
        }),
      }),
    ).toEqual([
      "TP-Link switch (192.168.50.2) sent UDP traffic to every device on the network (broadcast to 255.255.255.255).",
      "It is Broadcast traffic.",
      "This traffic stayed inside your network.",
      "The rule looks for signs of malware (a trojan).",
      "How serious, as the engine rates it: critical (level 1 of 4; 1 is the most serious).",
      "Both Suricata and Snort alerted on this packet.",
    ]);
  });

  it("says when the engine's own check raised it, and names the site", () => {
    const snort = easyWords({
      alert: alert({
        engine: "snort", gid: 116, sid: 414, message: "(ipv4) IPv4 packet to broadcast dest address", class: null,
        src: "192.168.50.2:44847", dst: "255.255.255.255:29810", protocol: "UDP", severity: 3, both: true,
      }),
    });
    expect(snort).toContain(
      "This alert comes from Snort's own checks, not from a rule file. Snort says: IPv4 packet to broadcast dest address.",
    );
    expect(snort).toContain("Both Snort and Suricata alerted on this packet.");

    const suricata = easyWords({
      alert: alert({
        message: "SURICATA STREAM RST recv but no session", class: "Generic Protocol Command Decode",
        src: "192.168.50.165:55294", dst: "57.144.148.145:443", protocol: "TCP", names: "Instagram", names_source: "IP",
      }),
    });
    expect(suricata).toEqual([
      "A device on your network (192.168.50.165) sent TCP traffic to a server on the internet (57.144.148.145).",
      "It is probably for Instagram.",
      "This traffic went between your network and the internet.",
      "This alert comes from Suricata's own checks. Suricata says: STREAM RST recv but no session.",
      "How serious, as the engine rates it: low (level 3 of 4; 1 is the most serious).",
      "Only Suricata alerted on this packet.",
    ]);
  });

  it("warns about a program that matches known malware, and names an unknown class as it is", () => {
    const words = easyWords({
      alert: alert({ src: "192.168.50.165:1", dst: "1.2.3.4:443", class: "Some New Class", severity: 2 }),
      connection: { fingerprint: null, program: { name: "BadApp", source: "abuse.ch", malware: true }, site: null, service: null },
    });
    expect(words).toContain("Warning: the program that made this connection matches known malware (BadApp).");
    expect(words).toContain("The rule looks for traffic of the kind “Some New Class”.");
  });
});
