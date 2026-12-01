// One alert, whole, in a panel down the right side of the Alert Explorer:
// the alert in easy words (EasyWords.ts), what the list cuts short, the other alerts on its packet, its rule (why it
// fired, its text and what is known about it) and the alert's record as its
// own engine wrote it (GET /alerts/{id}).
import { useEffect, useRef, useState, type ReactNode } from "react";
import { SeverityCircles } from "./AlertExplorer";
import { Who } from "./DeviceName";
import { easyWords } from "./EasyWords";
import { NAMES, ruleName, useApi, type AlertDetails, type AlertRow, type RawRecord } from "./api";
import { stamp } from "./time";

/** "why_triggered" as a heading: "Why triggered". */
function heading(key: string): string {
  const words = key.replace(/_/g, " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

/** A value of the combined JSON: text as text, a list of texts as a list,
 * anything else as indented JSON. */
function Value({ value }: { value: unknown }) {
  if (typeof value === "string" || typeof value === "number" || typeof value === "boolean") return <p>{String(value)}</p>;
  if (Array.isArray(value) && value.every((item) => typeof item === "string")) {
    return (
      <ul>
        {value.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    );
  }
  return <pre>{JSON.stringify(value, null, 2)}</pre>;
}

/** The rule's entry among the file's rules: "snort_signature:116:444:1". */
export function ruleEntry(rules: AlertDetails["rules"], alert: AlertRow): Record<string, unknown> | null {
  const name = `${alert.engine}_signature:${alert.gid ?? 1}:${alert.sid}:${alert.rev}`;
  return rules?.[name] ?? null;
}

/** Where each engine writes its records on the IDS. */
const LOGS: Record<string, string> = {
  snort: "/var/log/snort/alert_json.txt",
  suricata: "/var/log/suricata/eve.json",
};

/** The alert's record as its own engine wrote it, as indented JSON or as
 * the one line the engine wrote. */
export function RawOutput({ record }: { record: RawRecord }) {
  const [oneLine, setOneLine] = useState(false);
  const [copied, setCopied] = useState(false);
  const text =
    typeof record.record === "string" ? record.record : JSON.stringify(record.record, null, oneLine ? undefined : 2);
  const copy = () => {
    navigator.clipboard?.writeText(text).then(
      () => setCopied(true),
      () => setCopied(false),
    );
  };
  return (
    <section>
      <div className="raw-head">
        <h3>Raw alert</h3>
        <label>
          <input type="checkbox" checked={oneLine} onChange={(event) => setOneLine(event.target.checked)} /> one line
        </label>
      </div>
      <div className="raw-record">
        <h4>
          {NAMES[record.engine] ?? record.engine}
          <span className="muted"> · {LOGS[record.engine] ?? ""}</span>
          <button type="button" className="link" onClick={copy}>
            {copied ? "copied" : "copy"}
          </button>
        </h4>
        <pre className={oneLine ? "raw one-line" : "raw"}>{text}</pre>
      </div>
    </section>
  );
}

type Connection = NonNullable<AlertDetails["connection"]>;

/** The connection's client fingerprint (JA4, with its JA3), and whether
 * the Client Hello read from the packet gives the same. */
export function Fingerprint({ connection }: { connection: Connection }) {
  const check = connection.packet_check;
  if (!check) return <code>{connection.fingerprint}</code>;
  return (
    <>
      <code title={check.ja4_r}>{check.ja4}</code>
      {check.result === "same" && <span className="muted"> ✓ the same from the packet</span>}
      {check.result === "added" && <span className="muted"> from the packet</span>}
      <div className="muted" title={check.ja3_string}>
        JA3 {check.ja3}
      </div>
      {check.result === "added" && (
        <div className="muted">
          {check.suricata_ja4
            ? `Suricata's alert came before the Client Hello was all there (its JA4: ${check.suricata_ja4}); this is worked out from the Client Hello in its packets.`
            : "Suricata's alert has no TLS details; this is worked out from the Client Hello in its packets."}
        </div>
      )}
      {check.result === "differs" && (
        <div className="differs">
          Suricata&apos;s alert has {[check.suricata_ja4 && `JA4 ${check.suricata_ja4}`, check.suricata_ja3 && `JA3 ${check.suricata_ja3}`]
            .filter(Boolean)
            .join(", ")}
          , not what the Client Hello in the packet gives
        </div>
      )}
    </>
  );
}

function Fact({ name, children }: { name: string; children: ReactNode }) {
  return (
    <>
      <dt>{name}</dt>
      <dd>{children}</dd>
    </>
  );
}

export function AlertDetail({
  id,
  onOpen,
  onRule,
  onClose,
  onUnauthorized,
}: {
  id: number;
  /** Another alert of the packet, clicked. */
  onOpen: (id: number) => void;
  /** Its rule, for the Rule filter. */
  onRule: (rule: string) => void;
  onClose: () => void;
  onUnauthorized: () => void;
}) {
  const { data, error } = useApi<AlertDetails>(`/alerts/${id}`, {}, onUnauthorized);
  const panel = useRef<HTMLElement>(null);
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    // A click anywhere outside the panel closes it, but on an alert's row,
    // which opens that alert in it instead.
    const onClick = (event: MouseEvent) => {
      const target = event.target;
      if (!(target instanceof Element) || !target.isConnected) return;
      if (panel.current?.contains(target) || target.closest(".alert-table tbody tr")) return;
      onClose();
    };
    window.addEventListener("keydown", onKey);
    document.addEventListener("click", onClick);
    return () => {
      window.removeEventListener("keydown", onKey);
      document.removeEventListener("click", onClick);
    };
  }, [onClose]);

  // The last alert stays while the next one clicked is fetched.
  const alert = data?.alert;
  const rule = alert ? ruleEntry(data.rules, alert) : null;
  const { why_triggered: why, rule_text: text, ids_output: always, ...known } = rule ?? {};
  // A TLS or QUIC connection's program and service, each name once: a
  // service named the same as the program shows only its site.
  const connection = data?.connection;
  // Only this alert's own record, as its engine wrote it: not the other
  // engine's alerts on the packet or Snort's record of the TLS connection.
  const own = alert ? data.raw?.find((raw) => raw.id === alert.id && raw.engine === alert.engine && !raw.source) : undefined;
  const serviceShown =
    !!connection?.service && connection.service.toLowerCase() !== (connection.program?.name ?? "").toLowerCase();

  return (
    <aside className="drawer" aria-label="Alert" ref={panel}>
      <div className="drawer-head">
        {alert ? (
          <h2>
            <SeverityCircles severity={alert.severity} /> {alert.message}
          </h2>
        ) : (
          <h2 className="muted">{error ? "" : "Loading…"}</h2>
        )}
        <button type="button" title="Close (Esc, or click outside)" aria-label="Close" onClick={onClose}>
          ✕
        </button>
      </div>
      {error && <p className="error">{error}</p>}
      {alert && (
        <>
          <section className="easy-words" aria-label="In easy words">
            <h3>In easy words</h3>
            {easyWords(data).map((sentence) => (
              <p key={sentence}>{sentence}</p>
            ))}
          </section>
          <dl className="facts">
            <Fact name="Time">{stamp(alert.time_ms)} PKT</Fact>
            <Fact name="Engine">{NAMES[alert.engine] ?? alert.engine}</Fact>
            <Fact name="Rule">
              {ruleName(alert)}{" "}
              <button type="button" className="link" onClick={() => onRule(ruleName(alert))}>
                show its alerts
              </button>
            </Fact>
            {alert.class && <Fact name="Class">{alert.class}</Fact>}
            {alert.protocol && <Fact name="Protocol">{[alert.protocol, alert.service].filter(Boolean).join(" · ")}</Fact>}
            {alert.app && (
              <Fact name="App">
                {alert.app} <span className="muted">as OpenAppID named it</span>
              </Fact>
            )}
            {alert.lan && (
              <Fact name="Traffic">
                {alert.lan} <span className="muted">(LAN)</span>
                <div className="muted">
                  Stays in the lab: named by its port, protocol, or what its multicast or broadcast address is for.
                </div>
              </Fact>
            )}
            {connection?.program && (
              <Fact name="Program">
                {connection.program.name}{" "}
                <span className={connection.program.malware ? "malware" : "muted"}>
                  {connection.program.malware ? "known malware, " : ""}from {connection.program.source}
                </span>
              </Fact>
            )}
            {connection?.site && (
              <Fact name={serviceShown ? "Service" : "Site"}>
                {serviceShown ? (
                  <>
                    {connection.service} <span className="muted">{connection.site}</span>
                  </>
                ) : (
                  connection.site
                )}
                {connection.source && <span className="muted"> ({connection.source})</span>}
                {connection.seen_by && connection.seen_by.length > 1 && (
                  <span className="muted"> ✓ both engines</span>
                )}
                {connection.seen_by?.length === 1 && connection.seen_by[0] === "snort" && (
                  <span className="muted"> from Snort&apos;s record of this connection</span>
                )}
                {connection.snort_site && (
                  <div className="differs">
                    Snort recorded {connection.snort_service ? `${connection.snort_service} ` : ""}
                    {connection.snort_site} for this connection
                  </div>
                )}
                {connection.by_dns && (
                  <div className="muted">
                    From DNS: {connection.by_dns.client} looked up {connection.site} and got {connection.server} (last
                    at {stamp(connection.by_dns.time_ms)} PKT).
                  </div>
                )}
                {connection.by_address && (
                  <div className="muted">
                    From the IP, probable: this alert&apos;s packets carry no site name, but {connection.server} was
                    reached as {connection.site} in a TLS handshake. One address can serve several sites.
                  </div>
                )}
              </Fact>
            )}
            {connection?.owner && !connection.site && (
              <Fact name="Network">
                {connection.owner.name} <span className="muted">(IP)</span>{" "}
                <span className="muted">
                  AS{connection.owner.asn}
                  {connection.owner.country && ` · ${connection.owner.country}`} · {connection.owner.description}
                </span>
                <div className="muted">
                  From the IP, probable: nothing in this traffic names it, so this is who owns {connection.server}, the
                  network the server runs on, not necessarily the app.
                </div>
              </Fact>
            )}
            {(connection?.packet_check || connection?.fingerprint) && (
              <Fact name="Fingerprint">
                <Fingerprint connection={connection} />
              </Fact>
            )}
            {connection?.encryption && (
              <Fact name="Encryption">
                {[connection.encryption.version, connection.encryption.cipher, connection.encryption.curve]
                  .filter(Boolean)
                  .join(" · ")}
              </Fact>
            )}
            {connection?.certificate && (
              <Fact name="Certificate">
                {connection.certificate.subject}
                {connection.certificate.issuer && (
                  <div className="muted">issued by {connection.certificate.issuer}</div>
                )}
              </Fact>
            )}
            {alert.src && (
              <Fact name="Source">
                <Who key={`src ${alert.id}`} endpoint={alert.src} who={alert.src_name} />
              </Fact>
            )}
            {alert.dst && (
              <Fact name="Destination">
                <Who key={`dst ${alert.id}`} endpoint={alert.dst} who={alert.dst_name} />
              </Fact>
            )}
            <Fact name="Alert ID">{alert.uid}</Fact>
            <Fact name="Packet ID">
              {alert.packet}
              {alert.both && <span className="muted"> · both engines alerted on it</span>}
            </Fact>
          </dl>

          {data.same_packet.length > 0 && (
            <section>
              <h3>Also on this packet</h3>
              <ul className="mates">
                {data.same_packet.map((other) => (
                  <li key={other.id}>
                    <button type="button" className="link" title="Open this alert" onClick={() => onOpen(other.id)}>
                      {NAMES[other.engine] ?? other.engine} {ruleName(other)}
                    </button>{" "}
                    {other.message}
                  </li>
                ))}
              </ul>
            </section>
          )}

          {rule && (
            <section>
              <h3>The rule</h3>
              {typeof why === "string" && <p>{why}</p>}
              {typeof text === "string" && <pre className="rule-text">{text}</pre>}
              {Object.entries(known).map(([key, value]) => (
                <div key={key}>
                  <h4>{heading(key)}</h4>
                  <Value value={value} />
                </div>
              ))}
              {always !== undefined && (
                <div>
                  <h4>On every alert of this rule</h4>
                  <Value value={always} />
                </div>
              )}
            </section>
          )}

          {(["cves", "attack_techniques"] as const).map(
            (key) =>
              data[key] && (
                <section key={key}>
                  <h3>{key === "cves" ? "CVEs" : "ATT&CK techniques"}</h3>
                  <Value value={data[key]} />
                </section>
              ),
          )}

          {own && <RawOutput key={own.id} record={own} />}
        </>
      )}
    </aside>
  );
}
