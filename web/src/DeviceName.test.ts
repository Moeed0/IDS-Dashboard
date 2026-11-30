import { describe, expect, it } from "vitest";
import { bareAddress, isPrivateAddress } from "./api";
import { whoText } from "./DeviceName";

describe("device names", () => {
  it("takes the address out of an endpoint", () => {
    expect(bareAddress("192.168.50.165:443")).toBe("192.168.50.165");
    expect(bareAddress("[fe80::1]:5353")).toBe("fe80::1");
    expect(bareAddress("ff02::fb")).toBe("ff02::fb");
    expect(bareAddress("192.168.50.1")).toBe("192.168.50.1");
  });

  it("knows a lab address from an internet one", () => {
    expect(isPrivateAddress("192.168.50.165")).toBe(true);
    expect(isPrivateAddress("fe80::1")).toBe(true);
    expect(isPrivateAddress("142.250.181.142")).toBe(false);
    expect(isPrivateAddress("172.32.0.1")).toBe(false);
  });

  it("writes an address with its name for a list cell", () => {
    expect(whoText("192.168.50.1:53", { name: "Archer C6 router", kind: "given" })).toBe("192.168.50.1:53 · Archer C6 router");
    expect(whoText("10.0.0.9", undefined)).toBe("10.0.0.9");
  });
});
