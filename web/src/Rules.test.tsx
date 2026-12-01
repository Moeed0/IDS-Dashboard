import { describe, expect, it } from "vitest";
import { listedRuleName } from "./Rules";
import { changeWords } from "./RulesOff";
import type { ListedRule } from "./api";

const rule = (gid: number, sid: number, rev: number | null): ListedRule => ({
  engine: "snort", gid, sid, rev, message: null, protocol: null, classtype: null, severity: 3, builtin: false,
  category: null, cves: [], mitre: [], alerts: 0, on: true,
});

describe("listedRuleName", () => {
  it("names a rule GID:SID:Rev, without the revision a built-in rule has none of", () => {
    expect(listedRuleName(rule(1, 1384, 8))).toBe("1:1384:8");
    expect(listedRuleName(rule(116, 414, null))).toBe("116:414");
  });
});

describe("changeWords", () => {
  it("says what Apply will do, starting with a capital", () => {
    expect(changeWords(2, 1)).toBe("Turn off 2 rules, turn 1 rule back on");
    expect(changeWords(0, 1)).toBe("Turn 1 rule back on");
  });
});
