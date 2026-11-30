// Who an address is, beside it: a lab device's given name, what a multicast
// or broadcast address is for, or the network that owns an internet address
// (ids/device_names.py). A lab device can be named, or renamed, from here.
import { useState } from "react";
import { bareAddress, errorText, isPrivateAddress, nameDevice, type DeviceName } from "./api";

const KIND_WORDS: Record<DeviceName["kind"], string> = {
  given: "named in the lab",
  special: "what this address is for",
  owner: "the network that owns this address (not necessarily the app)",
};

/** The name alone, as a short tag, its source on hover. */
export function WhoTag({ who }: { who?: DeviceName | null }) {
  if (!who) return null;
  return (
    <span className={`who ${who.kind}`} title={KIND_WORDS[who.kind]}>
      {who.name}
    </span>
  );
}

/** What a list cell shows for an address and its name, and its hover text. */
export function whoText(endpoint: string | null, who?: DeviceName | null): string {
  return [endpoint ?? "", who?.name ?? ""].filter(Boolean).join(" · ");
}

/** An address with its name, and for a lab device a way to name it. */
export function Who({ endpoint, who }: { endpoint: string | null; who?: DeviceName | null }) {
  const address = bareAddress(endpoint);
  const [named, setNamed] = useState<DeviceName | null | undefined>(undefined);
  const [error, setError] = useState("");
  const shown = named === undefined ? who : named;
  const canName = isPrivateAddress(address) && shown?.kind !== "special";
  const rename = () => {
    const name = window.prompt(`Name for ${address} (empty takes the name away)`, shown?.kind === "given" ? shown.name : "");
    if (name === null) return;
    setError("");
    nameDevice(address, name.trim())
      .then(() => setNamed(name.trim() ? { name: name.trim(), kind: "given" } : null))
      .catch((reason: unknown) => setError(errorText(reason)));
  };
  return (
    <>
      {endpoint} <WhoTag who={shown} />
      {canName && (
        <button type="button" className="link name-it" onClick={rename}>
          {shown?.kind === "given" ? "rename" : "name it"}
        </button>
      )}
      {error && <div className="error">{error}</div>}
    </>
  );
}
