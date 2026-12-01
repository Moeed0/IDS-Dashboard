import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { RawOutput, ruleEntry } from "./AlertDetail";
import { EngineIcon, SeverityCircles, appTraffic, appTrafficText, arrived, filledCircles, packetKey, packetShades, tableRequest } from "./AlertExplorer";
import type { AlertRow } from "./api";

/** A row on ``packet``; the list puts the newest first. */
function row(id: number, packet: number | string): AlertRow {
  return {
    id, packet: String(packet), uid: `uid-${id}`, engine: "suricata", time_ms: id * 1000, rule: "1:1:1", gid: 1, sid: 1, rev: 1,
    message: "", class: null, severity: 3, protocol: null, service: null, src: null, dst: null, both: false,
  };
}

describe("appTraffic", () => {
  it("says what named the traffic, and Unidentified when nothing did", () => {
    expect(appTraffic({ ...row(1, 1), names: "YouTube", names_source: "DNS", app: "HTTPS" })).toEqual({
      text: "YouTube",
      source: "DNS",
      named: true,
    });
    expect(appTrafficText({ ...row(1, 1), names: "Instagram", names_source: "IP" })).toBe("Instagram (IP)");
    expect(appTrafficText({ ...row(1, 1), names: "YouTube" })).toBe("YouTube (TLS)");
    expect(appTrafficText({ ...row(1, 1), engine: "snort", app: "DNS" })).toBe("DNS (App ID)");
    expect(appTraffic({ ...row(1, 1), service: "tls" })).toEqual({ text: "Unidentified", named: false });
    expect(appTrafficText({ ...row(1, 1), service: "dns" })).toBe("Unidentified");
    expect(appTrafficText(row(1, 1))).toBe("Unidentified");
    // Traffic in the lab, when nothing before it names it.
    expect(appTrafficText({ ...row(1, 1), lan: "SSDP (UPnP)" })).toBe("SSDP (UPnP) (LAN)");
    expect(appTrafficText({ ...row(1, 1), engine: "snort", app: "IGMP", lan: "IGMP" })).toBe("IGMP (App ID)");
    expect(appTrafficText({ ...row(1, 1), names: "YouTube", names_source: "DNS", lan: "DNS" })).toBe("YouTube (DNS)");
  });

  it("shows each engine as a badge with its name on hover", () => {
    const html = renderToStaticMarkup(<EngineIcon engine="snort" />);
    expect(html).toContain('title="Snort"');
    expect(html).toContain(">Sn<");
  });
});

const shaded = (shades: Map<string, boolean>) => [...shades].filter(([, shade]) => shade).map(([packet]) => packet);

describe("packetShades", () => {
  it("shades every other packet from the bottom, a packet's rows together", () => {
    const shades = packetShades([row(9, 5), row(8, 5), row(7, 4), row(6, 3), row(5, 3)], new Map());

    expect(Object.fromEntries(shades)).toEqual({ 3: false, 4: true, 5: false });
  });

  it("names a row without a packet by its own UID", () => {
    const rows = [row(2, 2), { ...row(1, 1), packet: undefined }];

    expect(Object.fromEntries(packetShades(rows, new Map()))).toEqual({ "uid-1": false, 2: true });
    expect(packetKey({ ...row(1, 1), packet: undefined, uid: undefined })).toBe("1");
  });

  it("keeps each packet's shade across a refresh, as new packets arrive on top", () => {
    const first = packetShades([row(9, 5), row(7, 4), row(6, 3)], new Map());
    // Packet 6 came in on top, and packet 3 went to the next page.
    const second = packetShades([row(10, 6), row(9, 5), row(7, 4)], first);

    expect(shaded(first)).toEqual(["4"]);
    expect(Object.fromEntries(second)).toEqual({ 4: true, 5: false, 6: true });
  });

  it("changes a kept shade only where it would match the packet below", () => {
    // 4 and 5 were both plain, apart (a packet between them is gone now).
    const previous = new Map([["5", false], ["4", false]]);

    expect(Object.fromEntries(packetShades([row(9, 5), row(7, 4)], previous))).toEqual({ 4: false, 5: true });
  });
});

describe("severity circles", () => {
  it("fills one circle more for each step more severe", () => {
    expect([1, 2, 3, 4].map(filledCircles)).toEqual([3, 2, 1, 0]);
    expect([0, 5].map(filledCircles)).toEqual([3, 0]);
  });

  it("draws three circles, says the severity, and colours them by it", () => {
    const markup = renderToStaticMarkup(<SeverityCircles severity={2} />);

    expect(markup.match(/<i/g)).toHaveLength(3);
    expect(markup.match(/class="filled"/g)).toHaveLength(2);
    expect(markup).toContain('title="Severity 2: high"');
    expect(markup).toContain("level-2");
  });
});

describe("arrived", () => {
  it("names the rows that were not in the list a moment ago", () => {
    const rows = [row(9, 5), row(8, 5), row(7, 4)];

    expect([...arrived(new Set([7, 6]), rows)]).toEqual([9, 8]);
    // Nothing to compare with (the first answer, or another list): none.
    expect(arrived(null, rows).size).toBe(0);
  });
});

describe("ruleEntry", () => {
  it("finds the alert's rule among the packet's by engine_signature:GID:SID:REV", () => {
    const alert = { ...row(1, 1), engine: "snort" as const, rule: "116:444:1", gid: 116, sid: 444, rev: 1 };

    expect(ruleEntry({ "snort_signature:116:444:1": { rule_text: "a" }, "suricata_signature:1:2001119:6": {} }, alert)).toEqual({ rule_text: "a" });
    // Another revision of the rule is another rule.
    expect(ruleEntry({ "snort_signature:116:444:2": { rule_text: "b" } }, alert)).toBeNull();
    expect(ruleEntry({ "suricata_signature:1:2001119:6": {} }, alert)).toBeNull();
    expect(ruleEntry(undefined, alert)).toBeNull();
  });
});

describe("tableRequest", () => {
  it("keeps the engine the filters chose in the combined list", () => {
    // The combined table has no engine of its own: Snort chosen means Snort.
    expect(tableRequest({ engine: "snort", last: 20 }, undefined, 2)).toEqual({ engine: "snort", last: 20, page: 2 });
    expect(tableRequest({ last: 20 }, undefined, 1)).toEqual({ last: 20, page: 1 });
  });

  it("asks each side-by-side table for its own engine", () => {
    expect(tableRequest({ last: 20 }, "suricata", 1)).toEqual({ last: 20, engine: "suricata", page: 1 });
  });
});

describe("RawOutput", () => {
  it("shows the alert's record whole, with the file its engine wrote it to", () => {
    const record = { id: 2, engine: "suricata" as const, uid: "01M6002", record: { alert: { signature_id: 2001119 }, event_type: "alert" } };
    const html = renderToStaticMarkup(<RawOutput record={record} />);

    expect(html).toContain("Raw alert");
    expect(html).toContain("Suricata");
    expect(html).toContain("/var/log/suricata/eve.json");
    expect(html).toContain("&quot;signature_id&quot;: 2001119");
    expect(html).not.toContain("alert_json.txt");
  });

  it("names Snort's alert log for a Snort alert", () => {
    const record = { id: 1, engine: "snort" as const, uid: "01M6001", record: { sid: 14, gid: 129 } };
    const html = renderToStaticMarkup(<RawOutput record={record} />);

    expect(html).toContain("/var/log/snort/alert_json.txt");
    expect(html).toContain("&quot;gid&quot;: 129");
  });
});
