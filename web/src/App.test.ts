import { describe, expect, it } from "vitest";
import { pageAddress, pageFromHash } from "./App";

describe("the page in the address", () => {
  it("is read from the address's #, the Overview without one", () => {
    expect(pageFromHash("#devices")).toBe("devices");
    expect(pageFromHash("#alerts")).toBe("alerts");
    expect(pageFromHash("#fingerprints")).toBe("fingerprints");
    expect(pageFromHash("")).toBe("overview");
    expect(pageFromHash("#")).toBe("overview");
    // A page there isn't, as a reload of an old bookmark would ask for.
    expect(pageFromHash("#settings")).toBe("overview");
  });

  it("is written as a #, the Overview's address without one", () => {
    expect(pageAddress("rules", { pathname: "/", search: "" })).toBe("#rules");
    expect(pageAddress("overview", { pathname: "/", search: "" })).toBe("/");
    expect(pageAddress("overview", { pathname: "/", search: "?a=1" })).toBe("/?a=1");
  });
});
