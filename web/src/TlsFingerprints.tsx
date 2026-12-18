// The TLS fingerprints each device has used (/tls-fingerprints): which
// program opened its encrypted connections, never what was sent inside.
// Suricata gives each handshake's JA4 and JA3. The program is named from the
// threat-intel database when it knows the fingerprint (or from a name given
// with scripts/tls_fingerprints.py --label), and its services as tags, each
// with how many of its sites it went to: a click on one lists them below.
// Each name is written once.
import { useState, type ReactNode } from "react";
import { count, useApi, useNow, type PacketOnlyFingerprint, type TlsFingerprint } from "./api";
import { Who, whoText } from "./DeviceName";
import { clock } from "./time";

// Handshakes are stored within seconds; a minute is enough for this list.
const REFRESH_MS = 60_000;

/** A small label before a value or on its own: JA4, JA3, TLS, QUIC. */
function Tag({ children, title }: { children: ReactNode; title?: string }) {
  return (
    <span className="fp-tag" title={title}>
      {children}
    </span>
  );
}

/** A tag that opens what it counts below its row, and closes it again. */
function OpenTag({
  children,
  open,
  title,
  onToggle,
}: {
  children: ReactNode;
  open: boolean;
  title: string;
  onToggle: () => void;
}) {
  return (
    <button type="button" className={open ? "open-tag open" : "open-tag"} aria-expanded={open} title={title} onClick={onToggle}>
      {children}
    </button>
  );
}

const plural = (value: number, word: string) => `${count(value)} ${word}${value === 1 ? "" : "s"}`;

/** The program (when known), then its services as tags, each with how many
 * of its sites it went to; a click on a tag lists them below the tags (and
 * a second click closes it), as plain text to read or copy. Each name is
 * written once: the sites of a service named the same as the program are
 * "sites", those of no known service "other sites". */
export function Services({ row }: { row: TlsFingerprint }) {
  const [open, setOpen] = useState<string | null>(null);
  const known = row.app ? null : row.known_app;
  const program = row.app || known?.name || "";
  const tags = serviceTags(row);
  const opened = tags.find((tag) => tag.label === open);
  return (
    <div className="services">
      {program && (
        <div>
          <strong>{program}</strong>{" "}
          <span className={known?.malware ? "malware" : "muted"}>
            {known ? `${known.malware ? "known malware, " : ""}from ${known.source}` : "named in the lab"}
          </span>
        </div>
      )}
      {(row.name_doubts ?? []).map((doubt) => (
        <div key={doubt} className="warning name-doubt">
          {doubt}
        </div>
      ))}
      {(row.same_library?.length ?? 0) > 0 && (
        <div
          className="muted"
          title="Other fingerprints with the same last part of the JA4: the TLS extensions and signature algorithms, which the TLS library sets"
        >
          Same TLS library as {sameLibrary(row.same_library ?? [])}
        </div>
      )}
      {!tags.length && !program && <div className="muted">none named</div>}
      {tags.length > 0 && (
        <div className="service-tags">
          {tags.map(({ label, sites }) => (
            <OpenTag
              key={label}
              open={open === label}
              title={`${plural(sites.length, "site")}: ${open === label ? "click to hide" : "click to list"}`}
              onToggle={() => setOpen(open === label ? null : label)}
            >
              {label} <span className="open-count">{count(sites.length)}</span>
            </OpenTag>
          ))}
        </div>
      )}
      {opened && <div className="opened">{opened.sites.join(", ")}</div>}
    </div>
  );
}

/** The names of the fingerprints made by the same TLS library: the first
 * three, and how many more. */
export function sameLibrary(names: string[]): string {
  const shown = names.slice(0, 3).map((name) => `“${name}”`);
  if (names.length > 3) shown.push(`${names.length - 3} more`);
  return shown.length < 2 ? shown.join("") : `${shown.slice(0, -1).join(", ")} and ${shown[shown.length - 1]}`;
}

/** Its services' tags, in the order of its services (the sites of no known
 * service last), each with its sites: a service's name, "sites" for a
 * service named the same as its program (written once, as the program),
 * and "other sites" for those of no known service ("sites" when no
 * service is named). */
export function serviceTags(row: TlsFingerprint): { label: string; sites: string[] }[] {
  const groups = (row.services ?? [{ name: null, sites: row.sites }]).filter((group) => group.sites.length);
  const program = (row.app || row.known_app?.name || "").trim().toLowerCase();
  const same = (name: string | null) => !!name && name.toLowerCase() === program;
  const named = groups.some((group) => group.name);
  return groups.map((group) => ({
    label: group.name === null ? (named ? "other sites" : "sites") : same(group.name) ? "sites" : group.name,
    sites: group.sites,
  }));
}

/** A JA4 with a place to break after each part (t13d1516h2_ 8daaf6152771_
 * 02713d6af862), so a narrow column takes it whole parts at a time. */
function Breakable({ text }: { text: string }) {
  const parts = text.split(/(?<=[_:])/);
  return (
    <span className="fingerprint">
      {parts.map((part, index) => (
        <span key={index}>
          {part}
          {index < parts.length - 1 && <wbr />}
        </span>
      ))}
    </span>
  );
}

/** Its fingerprints, each after a tag saying which: the JA4 (or the JA3 when
 * Suricata gave no JA4), the newest of its other JA3s with a "+N" tag that
 * lists the rest below it, then TLS or QUIC and its ALPN. A fingerprint
 * Suricata gave no JA3 for has no JA3 line. */
function Fingerprints({ row }: { row: TlsFingerprint }) {
  const [open, setOpen] = useState(false);
  const own = row.fingerprint.startsWith("ja3:") ? row.fingerprint.slice(4) : null;
  // The JA3s, less the one the fingerprint already is.
  const ja3 = row.ja3.filter((hash) => hash !== own);
  return (
    <>
      <div className="fp-line">
        <Tag title={own === null ? "Its JA4" : "Its JA3: Suricata gave no JA4"}>{own === null ? "JA4" : "JA3"}</Tag>
        <Breakable text={own ?? row.fingerprint} />
      </div>
      {ja3.length > 0 && (
        <div className="fp-line muted">
          <Tag title="The JA3 of its newest connection">JA3</Tag>
          {ja3[0]}
          {ja3.length > 1 && (
            <>
              {" "}
              <OpenTag
                open={open}
                title={`${plural(ja3.length - 1, "other JA3")} with this JA4: ${open ? "click to hide" : "click to list"}`}
                onToggle={() => setOpen(!open)}
              >
                +{count(ja3.length - 1)}
              </OpenTag>
            </>
          )}
        </div>
      )}
      {open && ja3.length > 1 && (
        <div className="opened">
          {ja3.slice(1).map((hash) => (
            <div key={hash}>{hash}</div>
          ))}
        </div>
      )}
      <div className="fp-line">
        {row.protocols.map((protocol) => (
          <Tag key={protocol}>{protocol.toUpperCase()}</Tag>
        ))}
        {row.alpn.length > 0 && <span className="muted">{row.alpn[0]}</span>}
      </div>
    </>
  );
}

/** The fingerprints as a table, newest first; without the Device column on
 * one device's page. */
export function FingerprintTable({
  rows,
  now,
  showDevice = true,
}: {
  rows: TlsFingerprint[];
  now: number;
  showDevice?: boolean;
}) {
  return (
    <div className="table-wrap">
      <table className="fingerprint-table">
        <thead>
          <tr>
            {showDevice && <th>Device</th>}
            <th>Fingerprint</th>
            <th className="number">Connections</th>
            <th>Names and sites</th>
            <th>Last seen</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => {
            const key = `${row.device} ${row.fingerprint}`;
            return (
              <tr key={key}>
                {showDevice && (
                  <td className="device">
                    <Who key={key} endpoint={row.device} who={row.device_name} />
                  </td>
                )}
                <td className="mono">
                  <Fingerprints row={row} />
                </td>
                <td className="number">
                  {count(row.connections)}
                  {(row.checked ?? 0) > 0 && (
                    <div
                      className="muted"
                      title={`${plural(row.checked ?? 0, "handshake")} worked out again from the Client Hello in Suricata's saved packets: the same JA4`}
                    >
                      ✓ {count(row.checked ?? 0)}
                    </div>
                  )}
                </td>
                <td className="names">
                  <Services row={row} />
                </td>
                <td className="seen">
                  {clock(row.last_seen_ms, now)}
                  <div className="muted">first {clock(row.first_seen_ms, now)}</div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function TlsFingerprints({ onUnauthorized }: { onUnauthorized: () => void }) {
  const { data, error } = useApi<{ fingerprints: TlsFingerprint[]; packet_only?: PacketOnlyFingerprint[] }>(
    "/tls-fingerprints",
    {},
    onUnauthorized,
    REFRESH_MS,
  );
  const now = useNow();
  const [device, setDevice] = useState("");

  const rows = data?.fingerprints ?? [];
  const devices = [...new Set(rows.map((row) => row.device))].sort();
  const shown = device ? rows.filter((row) => row.device === device) : rows;

  return (
    <section className="fingerprints">
      <h2>TLS fingerprints</h2>
      <p className="muted">
        Which program each device used for its encrypted connections (JA4 and JA3, from Suricata), and the services
        and sites it went to. Never what was sent inside. Programs and services are named from the threat-intel
        database when it knows them. Suricata alerts on a fingerprint new on the network, new for a device or on
        the known-bad lists only while its TLS fingerprint rules are installed (they are out on the lab VM since 27
        November 2026); the fingerprints are recorded here either way. A tag with a number opens what it counts: a
        service&apos;s sites, or a fingerprint&apos;s other JA3s. &quot;✓&quot; under the connections: that many of its
        handshakes were worked out again here from the Client Hello in Suricata&apos;s saved packets (the connections
        it alerted on) and gave the same JA4. A name with a warning under it may be wrong: another fingerprint
        made by the same TLS library (the same last part of the JA4) is named as made by another one, or it has
        reached other services&apos; sites since it was named.
      </p>
      {(data?.packet_only?.length ?? 0) > 0 && (
        <div className="differs">
          In the packets but not in Suricata&apos;s records:
          <ul>
            {data?.packet_only?.map((item) => (
              <li key={`${item.device} ${item.ja4}`}>
                {item.device} <code>{item.ja4}</code>
                {item.site && ` · ${item.site}`} · {count(item.connections)}× · {clock(item.last_seen_ms, now)}
              </li>
            ))}
          </ul>
        </div>
      )}
      {error && <p className="error">{error}</p>}
      {data && !rows.length && <p className="muted">None yet: no device has opened a TLS or QUIC connection since this started.</p>}
      {devices.length > 1 && (
        <label>
          Device{" "}
          <select value={device} onChange={(event) => setDevice(event.target.value)}>
            <option value="">All ({devices.length})</option>
            {devices.map((address) => (
              <option key={address} value={address}>
                {whoText(address, rows.find((row) => row.device === address)?.device_name)}
              </option>
            ))}
          </select>
        </label>
      )}
      {shown.length > 0 && <FingerprintTable rows={shown} now={now} />}
    </section>
  );
}
