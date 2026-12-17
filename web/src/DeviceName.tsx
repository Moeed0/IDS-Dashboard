// Who an address is, beside it: a lab device's given name, or the network
// that owns an internet address (ids/device_names.py). A lab device can be
// named, or renamed, from here. What a multicast or broadcast address is for
// is in the App / Traffic column instead.
import { useState } from "react";
import { bareAddress, errorText, isPrivateAddress, nameDevice, type DeviceName } from "./api";

const KIND_WORDS: Record<DeviceName["kind"], string> = {
  given: "named in the lab",
  owner: "the network that owns this address (not necessarily the app)",
};

/** The name alone, as a short tag, its source on hover; where a long name is
 * cut short (`cut`), its whole name on hover too. */
export function WhoTag({ who, cut = false }: { who?: DeviceName | null; cut?: boolean }) {
  if (!who) return null;
  const source = KIND_WORDS[who.kind];
  return (
    <span className={`who ${who.kind}`} title={cut ? `${who.name}: ${source}` : source}>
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
  const canName = isPrivateAddress(address);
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
