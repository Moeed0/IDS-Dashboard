// One lab device on one page (/device): choose a device and the time, and
// see its alerts (from it, to it, the last), its activity (alerts over
// time, beside its tiles and as short as them), side by side every address
// it talked to (the most alerts first), its apps (as Snort's OpenAppID and
// its TLS or QUIC fingerprints name them, each tagged with which, with its
// alerts or connections in the time and how long it was in use) and the
// services its TLS connections went to in the time, each with how long it
// was in use and when it last reached one, then its alerts (each rule, how
// many from it and to it, each a way into the Alert Explorer, and its
// newest) and the TLS
// fingerprints it used (ids/devices.py). Its alerts in the time download,
// or go to the LLM PC, as the Alert Explorer's do. A ring in the corner
// fills until the next update.
import { useEffect, useRef, useState, type ReactNode } from "react";
import { EngineIcon } from "./AlertExplorer";
import type { SearchRequest } from "./AlertExplorer";
import { CombinedExport } from "./CombinedExport";
import { Who, WhoTag, whoText } from "./DeviceName";
import { LineChart } from "./LineChart";
import { NAMES, byEngine, count, useApi, useNow, useRemembered, type DeviceData, type DevicePage, type DeviceService, type Options, type Params } from "./api";
import { Tile } from "./Overview";
import { FingerprintTable } from "./TlsFingerprints";
import { clock, hourLabel, minuteLabel } from "./time";

// The stored alerts change by the second; the page updates every 30 seconds.
const REFRESH_MS = 30_000;
// An update this late (after its 30 seconds) turns the ring.
const LATE_MS = 2_000;
// The chart's frame (.chart): its border and padding across and down.
const FRAME_X = 22;
const FRAME_Y = 10;
// The chart is never shorter than this: enough to see its spikes.
const MIN_CHART_HEIGHT = 86;
// The chart's margins across (LineChart's, with its legend along the top).
const CHART_MARGINS_X = 64;
// Its time labels are at least this far apart.
const TICK_SPACING_PX = 56;
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

type ShowAlerts = (request: Omit<SearchRequest, "at">) => void;

/** The chart's time labels for a window: every few minutes in a short one,
 * every few hours in a day, each midnight in a week; twice as far apart
 * (and again) while they would be closer than TICK_SPACING_PX on a plot
 * ``plotWidth`` wide. */
export function chartTicks(windowMs: number, plotWidth = Infinity): { every: number; label: (ms: number) => string } {
  const ticks = (() => {
    if (windowMs <= 15 * MINUTE) return { every: 2 * MINUTE, label: minuteLabel };
    if (windowMs <= 30 * MINUTE) return { every: 5 * MINUTE, label: minuteLabel };
    if (windowMs <= HOUR) return { every: 10 * MINUTE, label: minuteLabel };
    if (windowMs <= 3 * HOUR) return { every: 30 * MINUTE, label: minuteLabel };
    if (windowMs <= 6 * HOUR) return { every: HOUR, label: hourLabel };
    if (windowMs <= 12 * HOUR) return { every: 2 * HOUR, label: hourLabel };
    if (windowMs <= 24 * HOUR) return { every: 3 * HOUR, label: hourLabel };
    return { every: 24 * HOUR, label: hourLabel };
  })();
  while ((windowMs / ticks.every) * TICK_SPACING_PX > plotWidth && ticks.every < windowMs) ticks.every *= 2;
  return ticks;
}

/** The Alert Explorer's time range for a window: the same length, else the
 * shortest that holds it (3 hours: the last 24 hours); "" for all stored. */
export function rangeFor(windowMs: number, ranges: Options["time_ranges"]): string {
  const holding = ranges
    .filter((range) => range.ms !== null && range.ms >= windowMs)
    .sort((a, b) => (a.ms ?? 0) - (b.ms ?? 0));
  return holding[0]?.label ?? "";
}

/** The filters (/export/selection) of the page's file: its device's
 * alerts, from it and to it, over its time as it last updated; null
 * without a device. */
export function deviceExport(page: DevicePage): Params | null {
  if (!page.device) return null;
  return { address: page.device.address, since_ms: page.start_ms, until_ms: page.end_ms };
}

/** An app on the device, with where its name came from: Snort's App ID on
 * its alerts, or the program its TLS fingerprints name. */
export interface DeviceApp {
  name: string;
  by: "Snort" | "TLS";
  /** The protocols its fingerprints were seen on, its tags: TLS, QUIC or
   * both (TLS first); none for Snort's. */
  protocols: string[];
  /** Its alerts (Snort), or the connections its fingerprints opened (TLS),
   * in the window; null when not known (TLS used in the window before
   * 16 Dec 2026, when the collector began counting them by the minute). */
  count: number | null;
  /** Its newest alert (Snort), or when one of its fingerprints was last used (TLS). */
  last_ms: number;
  /** The minutes in the window it had an alert in (Snort) or opened a
   * connection in (TLS); null when not known (TLS before 14 Dec 2026). */
  minutes: number | null;
}

/** The newest first; the same time by name. */
function newestFirst<T extends { name: string; last_ms: number }>(items: T[]): T[] {
  return items.sort((a, b) => b.last_ms - a.last_ms || a.name.localeCompare(b.name));
}

/** The programs its TLS fingerprints name, each once, with the connections
 * its fingerprints opened in the window (as the API counted them; null when
 * not known) and when one of them was last used, the newest first. */
export function fingerprintPrograms(device: DeviceData): DeviceApp[] {
  const programs = new Map<string, DeviceApp>();
  for (const row of device.fingerprints) {
    const program = row.app || row.known_app?.name;
    if (program) {
      const app = programs.get(program) ?? {
        name: program,
        by: "TLS",
        protocols: [],
        count: device.app_connections?.[program] ?? null,
        last_ms: 0,
        minutes: device.app_minutes?.[program] ?? null,
      };
      app.last_ms = Math.max(app.last_ms, row.last_seen_ms);
      for (const protocol of row.protocols) {
        if (!app.protocols.includes(protocol.toUpperCase())) app.protocols.push(protocol.toUpperCase());
      }
      programs.set(program, app);
    }
  }
  for (const app of programs.values()) app.protocols.sort((a, b) => protocolRank(a) - protocolRank(b) || a.localeCompare(b));
  return newestFirst([...programs.values()]);
}

/** TLS before QUIC, then any other. */
function protocolRank(protocol: string): number {
  const rank = ["TLS", "QUIC"].indexOf(protocol);
  return rank < 0 ? 2 : rank;
}

/** Its apps in one list: the names Snort's App ID gave its alerts and the
 * programs its TLS fingerprints name, each tagged with which, the newest first. */
export function deviceApps(device: DeviceData): DeviceApp[] {
  return newestFirst([
    ...device.apps.map(
      (app): DeviceApp => ({
        name: app.name,
        by: "Snort",
        protocols: [],
        count: app.alerts,
        last_ms: app.last_ms,
        minutes: app.minutes ?? null,
      }),
    ),
    ...fingerprintPrograms(device),
  ]);
}

/** How long an app was in use: "45 min", "2 h 5 min", "3 h". */
export function duration(minutes: number): string {
  const hours = Math.floor(minutes / 60);
  const rest = minutes % 60;
  if (!hours) return `${minutes} min`;
  return rest ? `${count(hours)} h ${rest} min` : `${count(hours)} h`;
}

/** The services it reached in the window, each with when it last reached
 * one of its sites, the newest first; one named like one of its programs
 * is left out, as the Apps box has it. */
export function deviceServices(device: DeviceData): DeviceService[] {
  const programs = new Set(fingerprintPrograms(device).map((app) => app.name));
  return (device.services ?? []).filter((service) => !programs.has(service.name));
}

/** A box; a fixed one keeps one height and scrolls inside. */
function Box({
  title,
  children,
  wide = false,
  fixed = false,
}: {
  title: ReactNode;
  children: ReactNode;
  wide?: boolean;
  fixed?: boolean;
}) {
  return (
    <section className={wide ? "device-box wide" : "device-box"}>
      <h3>{title}</h3>
      {fixed ? <div className="box-scroll">{children}</div> : children}
    </section>
  );
}

/** A ring that fills over the time to the next update, and turns while an
 * update is late or the first one hasn't come. */
function NextUpdate({ receivedMs, now }: { receivedMs: number | null; now: number }) {
  const late = receivedMs === null || now - receivedMs > REFRESH_MS + LATE_MS;
  const title = receivedMs === null || late
    ? "Updating…"
    : `Updates every ${REFRESH_MS / 1000} seconds; the last at ${clock(receivedMs, now)}`;
  return (
    <span className={late ? "next-update late" : "next-update"} title={title} role="img" aria-label={title}>
      <svg viewBox="0 0 20 20" aria-hidden="true">
        <circle className="track" cx="10" cy="10" r="7" />
        {/* A new answer starts the fill again. */}
        <circle key={receivedMs ?? 0} className="fill" cx="10" cy="10" r="7" style={{ animationDuration: `${REFRESH_MS}ms` }} />
      </svg>
    </span>
  );
}

/** An element's size on the page, in whole pixels, kept up to date. */
function useSize<T extends HTMLElement>() {
  const ref = useRef<T>(null);
  const [size, setSize] = useState<{ width: number; height: number } | null>(null);
  useEffect(() => {
    const element = ref.current;
    if (!element) return;
    const observer = new ResizeObserver(([entry]) => {
      const width = Math.round(entry.contentRect.width);
      const height = Math.round(entry.contentRect.height);
      setSize((previous) => (previous?.width === width && previous.height === height ? previous : { width, height }));
    });
    observer.observe(element);
    return () => observer.disconnect();
  }, []);
  return [ref, size] as const;
}

/** Its alerts over the time, in the top row beside its tiles: drawn at the
 * size the row leaves it, so it is as tall as the tiles (and never shorter
 * than MIN_CHART_HEIGHT), small but enough to see its spikes. */
function Activity({ device, page }: { device: DeviceData; page: DevicePage }) {
  const [ref, size] = useSize<HTMLDivElement>();
  const ticks = chartTicks(page.end_ms - page.start_ms, (size?.width ?? 0) - FRAME_X - CHART_MARGINS_X);
  const minutes = device.chart.step_ms / MINUTE;
  const per = minutes >= 60 ? `${minutes / 60} h` : minutes >= 1 ? `${minutes} min` : `${device.chart.step_ms / 1000} s`;
  return (
    <div className="device-activity" ref={ref}>
      {size && size.width > FRAME_X && (
        <LineChart
          startMs={device.chart.start_ms}
          stepMs={device.chart.step_ms}
          domain={[page.start_ms, page.end_ms]}
          tickEveryMs={ticks.every}
          tickLabel={ticks.label}
          off={device.chart.off}
          width={size.width - FRAME_X}
          height={Math.max(MIN_CHART_HEIGHT, size.height - FRAME_Y)}
          yLabel={`Its alerts per ${per}`}
          legend={`Activity: its alerts per ${per}, from it and to it`}
          series={byEngine(device.chart.alerts).map(([engine, values]) => ({
            name: NAMES[engine],
            values,
            color: `var(--${engine})`,
          }))}
        />
      )}
    </div>
  );
}

/** Every address it talked to, the most alerts first, each on one line: a
 * long name cut short, its whole name on hover. */
function Peers({ device }: { device: DeviceData }) {
  return (
    <Box title="Addresses" fixed>
      {device.peers.length ? (
        <div className="table-wrap">
          <table className="device-peers">
            <thead>
              <tr>
                <th>Address</th>
                <th className="number">Alerts</th>
              </tr>
            </thead>
            <tbody>
              {device.peers.map((peer) => (
                <tr key={peer.address}>
                  <td>
                    <div className="peer">
                      <span className="address">{peer.address}</span>
                      <WhoTag who={peer.name} cut />
                    </div>
                  </td>
                  <td className="number">{count(peer.alerts)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="muted">None</p>
      )}
    </Box>
  );
}

function Alerts({
  device,
  range,
  now,
  onShowAlerts,
}: {
  device: DeviceData;
  range: string;
  now: number;
  onShowAlerts: ShowAlerts;
}) {
  const address = device.address;
  // A count that opens the Alert Explorer on those alerts.
  const shown = (value: number, request: Omit<SearchRequest, "at">, title: string) =>
    value ? (
      <button type="button" className="link" title={title} onClick={() => onShowAlerts(request)}>
        {count(value)}
      </button>
    ) : (
      <span className="muted">–</span>
    );
  return (
    <Box
      wide
      title={
        <>
          Alerts{" "}
          <span className="box-links">
            <button type="button" className="link" onClick={() => onShowAlerts({ text: "", source: address, range })}>
              all from it
            </button>{" "}
            ·{" "}
            <button type="button" className="link" onClick={() => onShowAlerts({ text: "", destination: address, range })}>
              all to it
            </button>
          </span>
        </>
      }
    >
      {device.rules.length ? (
        <div className="table-wrap alerts-scroll">
          <table className="device-rules">
            <thead>
              <tr>
                <th className="engine">Engine</th>
                <th className="rule">Rule</th>
                <th className="number">From it</th>
                <th className="number">To it</th>
                <th>Message</th>
                <th className="when">Last</th>
              </tr>
            </thead>
            <tbody>
              {device.rules.map((rule) => {
                const name = `${rule.gid ?? ""}:${rule.sid ?? ""}`;
                return (
                  <tr key={`${rule.engine}:${name}:${rule.rev}`}>
                    <td className="engine">
                      <EngineIcon engine={rule.engine} />
                    </td>
                    <td className="rule">{rule.rule}</td>
                    <td className="number">
                      {shown(rule.from, { text: name, source: address, range }, "Show these alerts in the Alert Explorer")}
                    </td>
                    <td className="number">
                      {shown(rule.to, { text: name, destination: address, range }, "Show these alerts in the Alert Explorer")}
                    </td>
                    <td className="message" title={rule.message}>
                      {rule.message}
                    </td>
                    <td className="when" title="Its newest alert on this device">
                      {clock(rule.last_ms, now)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="muted">None in this time.</p>
      )}
    </Box>
  );
}

const IN_USE_WORDS: Record<DeviceApp["by"], string> = {
  Snort: "the minutes in this time it had an alert in",
  TLS: "the minutes in this time it opened a connection in",
};

/** On the right of an app's or a service's row, the same in both boxes: how
 * long it was in use (when known and any), then when it was last seen. */
function Times({
  minutes,
  inUse,
  lastMs,
  lastTitle,
  now,
}: {
  minutes: number | null | undefined;
  inUse: string;
  lastMs: number;
  lastTitle: string;
  now: number;
}) {
  const used = minutes ?? 0;
  return (
    <span className="times">
      {used > 0 && (
        <>
          <span className="in-use" title={`In use ${duration(used)}: ${inUse}`}>
            {duration(used)}
          </span>
          <span className="muted"> · </span>
        </>
      )}
      <span className="when" title={lastTitle}>
        {clock(lastMs, now)}
      </span>
    </span>
  );
}

/** Its tags: Snort, or the protocols of the fingerprints that name it. */
function AppTags({ app }: { app: DeviceApp }) {
  if (app.by === "Snort") {
    return (
      <span className="source-tag snort" title="Named by Snort's App ID on its alerts">
        Snort
      </span>
    );
  }
  return (
    <>
      {(app.protocols.length ? app.protocols : ["TLS"]).map((protocol) => (
        <span
          key={protocol}
          className={`source-tag ${protocol.toLowerCase()}`}
          title={`Named by its ${protocol} fingerprint (Suricata's JA4)`}
        >
          {protocol}
        </span>
      ))}
    </>
  );
}

/** Each app on two lines: its name on one (cut short with its whole name
 * on hover), with how long it was in use and when it was last seen on the
 * right; then its tags and its alerts or connections, in one row. */
function Apps({ device, now }: { device: DeviceData; now: number }) {
  const apps = deviceApps(device);
  return (
    <Box title="Apps" fixed>
      {apps.length ? (
        <ul className="device-list">
          {apps.map((app) => {
            const unit = app.by === "Snort" ? "alert" : "connection";
            return (
              <li key={`${app.by}:${app.name}`} className="two-lines">
                <div className="line">
                  <strong className="name" title={app.name}>
                    {app.name}
                  </strong>
                  <Times
                    minutes={app.minutes}
                    inUse={IN_USE_WORDS[app.by]}
                    lastMs={app.last_ms}
                    lastTitle="Last seen"
                    now={now}
                  />
                </div>
                <div className="app-facts">
                  <AppTags app={app} />{" "}
                  {/* Not known for an app used in this time before its connections were counted. */}
                  {app.count !== null && (
                    <span className="muted">
                      {count(app.count)} {unit}
                      {app.count === 1 ? "" : "s"}
                    </span>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      ) : (
        <p className="muted">None in this time.</p>
      )}
    </Box>
  );
}

/** Each service in one row: its name, with how long it was in use and when
 * it last reached one of its sites on the right, as the apps have them; the
 * sites of no known service under their domain, dimmer, with the sites on
 * hover. */
function Services({ device, now }: { device: DeviceData; now: number }) {
  const services = deviceServices(device);
  return (
    <Box title="Services" fixed>
      {services.length ? (
        <ul className="device-list">
          {services.map((service) => (
            <li key={`${service.domain ? "domain" : "service"}:${service.name}`}>
              <span
                className={service.domain ? "name domain" : "name"}
                title={
                  service.domain
                    ? `${service.name}, of no known service: ${(service.sites ?? []).join(", ")}`
                    : service.name
                }
              >
                {service.name}
              </span>
              {/* Its time in use is not known before the collector kept each site's minutes. */}
              <Times
                minutes={service.minutes}
                inUse="the minutes in this time it reached one of its sites"
                lastMs={service.last_ms}
                lastTitle="When it last reached one of its sites"
                now={now}
              />
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">None in this time.</p>
      )}
    </Box>
  );
}

export function Devices({
  options,
  onUnauthorized,
  onShowAlerts,
}: {
  options: Options;
  onUnauthorized: () => void;
  onShowAlerts: ShowAlerts;
}) {
  const [address, setAddress] = useRemembered<string>("ids-device", "");
  const [length, setLength] = useRemembered(
    "ids-device-length",
    options.default_top_rules_length,
    options.export_lengths,
  );
  const { data, error, receivedMs } = useApi<DevicePage>("/device", { address, length }, onUnauthorized, REFRESH_MS);
  const now = useNow();
  const device = data?.device ?? null;
  const devices = data?.devices ?? [];
  const totals = device ? byEngine(device.totals) : [];
  const sum = (key: "alerts" | "from" | "to") => totals.reduce((total, [, value]) => total + value[key], 0);
  const both = totals.length > 1;
  const connections = device?.fingerprints.reduce((total, row) => total + row.connections, 0) ?? 0;
  const exported = data ? deviceExport(data) : null;

  return (
    <section className="devices">
      <div className="section-head">
        <h2>Devices</h2>
        <label>
          Device
          <select value={address} onChange={(event) => setAddress(event.target.value)}>
            <option value="">Choose a device</option>
            {address && !devices.some((choice) => choice.address === address) && <option value={address}>{address}</option>}
            {devices.map((choice) => (
              <option key={choice.address} value={choice.address}>
                {`${whoText(choice.address, choice.name)} (${count(choice.alerts)})`}
              </option>
            ))}
          </select>
        </label>
        <label>
          Last
          <select value={length} onChange={(event) => setLength(event.target.value)}>
            {options.export_lengths.map((choice) => (
              <option key={choice}>{choice}</option>
            ))}
          </select>
        </label>
        <div className="toolbar-end">
          {data && exported && (
            <CombinedExport
              options={options}
              params={exported}
              topic={`${exported.address} ${data.length}`}
              none="No alerts from it or to it in this time"
              narrow="choose a shorter time"
              onUnauthorized={onUnauthorized}
            />
          )}
          <NextUpdate receivedMs={receivedMs} now={now} />
        </div>
      </div>
      {error && <p className="error">{error}</p>}
      {!data && !error && <p className="muted">Loading…</p>}

      {data && !device && (
        <>
          <p className="muted">
            Choose a lab device to see its alerts, apps, TLS fingerprints and activity together. The number beside each
            is its alerts over the last {length}, from it and to it.
          </p>
          {devices.length ? (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Device</th>
                    <th className="number">Alerts</th>
                  </tr>
                </thead>
                <tbody>
                  {devices.map((choice) => (
                    <tr key={choice.address}>
                      <td>
                        <button type="button" className="link" onClick={() => setAddress(choice.address)}>
                          {choice.address}
                        </button>{" "}
                        <WhoTag who={choice.name} />
                      </td>
                      <td className="number">{count(choice.alerts)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="muted">No lab device has alerts, a TLS fingerprint or a name yet.</p>
          )}
        </>
      )}

      {data && device && (
        <>
          <p className="device-title">
            <Who key={device.address} endpoint={device.address} who={device.name} />
          </p>
          {/* The top row: its two tiles side by side, its activity beside them. */}
          <div className="device-top">
            <div className="tiles">
              {/* Its alerts, from it and to it in brackets, and its last and first. */}
              <div className="tile">
                <div className="tile-label">Alerts</div>
                <div className="tile-value">
                  {count(sum("alerts"))}{" "}
                  <span className="tile-aside">
                    (from it {count(sum("from"))} · to it {count(sum("to"))})
                  </span>
                </div>
                {both && (
                  <div className="tile-detail">
                    {totals.map(([engine, value]) => `${NAMES[engine]} ${count(value.alerts)}`).join(" · ")}
                  </div>
                )}
                {device.last_ms !== null && (
                  <div className="tile-detail">
                    last {clock(device.last_ms, now)}
                    {device.first_ms !== null && ` · first ${clock(device.first_ms, now)}`}
                  </div>
                )}
              </div>
              <Tile
                label="TLS fingerprints"
                value={count(device.fingerprints.length)}
                details={device.fingerprints.length ? [`${count(connections)} connection${connections === 1 ? "" : "s"} in all`] : []}
              />
            </div>
            <Activity device={device} page={data} />
          </div>
          <div className="device-boxes">
            <Peers device={device} />
            <Apps device={device} now={now} />
            <Services device={device} now={now} />
            <Alerts
              device={device}
              range={rangeFor(data.end_ms - data.start_ms, options.time_ranges)}
              now={now}
              onShowAlerts={onShowAlerts}
            />
            <Box title="TLS fingerprints" wide>
              {device.fingerprints.length ? (
                <>
                  <p className="muted">
                    The fingerprints it used in the last {length}. Their connections are counted since recording
                    started, as on the TLS Fingerprints page.
                  </p>
                  <FingerprintTable rows={device.fingerprints} now={now} showDevice={false} />
                </>
              ) : (
                <p className="muted">None in this time.</p>
              )}
            </Box>
          </div>
        </>
      )}
    </section>
  );
}
