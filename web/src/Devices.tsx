// One lab device on one page (/device): choose a device and the time, and
// see in boxes its activity (alerts over time), who it talked to most,
// its alerts (each rule, how many from it and to it, each a way into the
// Alert Explorer), its apps (as Snort's OpenAppID and its TLS fingerprints
// name them) and the TLS fingerprints it used (ids/devices.py).
import { type ReactNode } from "react";
import { EngineIcon } from "./AlertExplorer";
import type { SearchRequest } from "./AlertExplorer";
import { Who, WhoTag, whoText } from "./DeviceName";
import { LineChart } from "./LineChart";
import { NAMES, byEngine, count, useApi, useNow, useRemembered, type DeviceData, type DevicePage, type Options } from "./api";
import { Tile } from "./Overview";
import { FingerprintTable } from "./TlsFingerprints";
import { clock, hourLabel, minuteLabel } from "./time";

// The stored alerts change by the second; a minute is enough for a summary.
const REFRESH_MS = 60_000;
const CHART_HEIGHT = 176;
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;

type ShowAlerts = (request: Omit<SearchRequest, "at">) => void;

/** The chart's time labels for a window: every few minutes in a short one,
 * every few hours in a day, each midnight in a week. */
export function chartTicks(windowMs: number): { every: number; label: (ms: number) => string } {
  if (windowMs <= 15 * MINUTE) return { every: 2 * MINUTE, label: minuteLabel };
  if (windowMs <= 30 * MINUTE) return { every: 5 * MINUTE, label: minuteLabel };
  if (windowMs <= HOUR) return { every: 10 * MINUTE, label: minuteLabel };
  if (windowMs <= 3 * HOUR) return { every: 30 * MINUTE, label: minuteLabel };
  if (windowMs <= 6 * HOUR) return { every: HOUR, label: hourLabel };
  if (windowMs <= 12 * HOUR) return { every: 2 * HOUR, label: hourLabel };
  if (windowMs <= 24 * HOUR) return { every: 3 * HOUR, label: hourLabel };
  return { every: 24 * HOUR, label: hourLabel };
}

/** The Alert Explorer's time range for a window: the same length, else the
 * shortest that holds it (3 hours: the last 24 hours); "" for all stored. */
export function rangeFor(windowMs: number, ranges: Options["time_ranges"]): string {
  const holding = ranges
    .filter((range) => range.ms !== null && range.ms >= windowMs)
    .sort((a, b) => (a.ms ?? 0) - (b.ms ?? 0));
  return holding[0]?.label ?? "";
}

/** What its TLS fingerprints name: each program once, with the connections
 * of its fingerprints (counted since recording started), and the services
 * of the sites they went to, each once. */
export function fingerprintApps(device: DeviceData): {
  programs: { name: string; connections: number }[];
  services: string[];
} {
  const programs = new Map<string, number>();
  const services = new Set<string>();
  for (const row of device.fingerprints) {
    const program = row.app || row.known_app?.name;
    if (program) programs.set(program, (programs.get(program) ?? 0) + row.connections);
    for (const group of row.services) if (group.name && group.name !== program) services.add(group.name);
  }
  return {
    programs: [...programs].map(([name, connections]) => ({ name, connections })).sort((a, b) => b.connections - a.connections),
    services: [...services].sort((a, b) => a.localeCompare(b)),
  };
}

function Box({ title, children, wide = false }: { title: ReactNode; children: ReactNode; wide?: boolean }) {
  return (
    <section className={wide ? "device-box wide" : "device-box"}>
      <h3>{title}</h3>
      {children}
    </section>
  );
}

function Activity({ device, page }: { device: DeviceData; page: DevicePage }) {
  const ticks = chartTicks(page.end_ms - page.start_ms);
  const minutes = device.chart.step_ms / MINUTE;
  const per = minutes >= 60 ? `${minutes / 60} h` : minutes >= 1 ? `${minutes} min` : `${device.chart.step_ms / 1000} s`;
  return (
    <Box title="Activity" wide>
      <LineChart
        startMs={device.chart.start_ms}
        stepMs={device.chart.step_ms}
        domain={[page.start_ms, page.end_ms]}
        tickEveryMs={ticks.every}
        tickLabel={ticks.label}
        off={device.chart.off}
        height={CHART_HEIGHT}
        yLabel={`Its alerts per ${per}`}
        series={byEngine(device.chart.alerts).map(([engine, values]) => ({
          name: NAMES[engine],
          values,
          color: `var(--${engine})`,
        }))}
      />
      <p className="muted">Its alerts per {per}, from it and to it.</p>
    </Box>
  );
}

function Peers({ device }: { device: DeviceData }) {
  return (
    <Box title="Talked to most">
      {device.peers.length ? (
        <div className="table-wrap">
          <table>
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
                    {peer.address} <WhoTag who={peer.name} />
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

function Alerts({ device, range, onShowAlerts }: { device: DeviceData; range: string; onShowAlerts: ShowAlerts }) {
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
        <div className="table-wrap">
          <table className="device-rules">
            <thead>
              <tr>
                <th className="engine">Engine</th>
                <th className="rule">Rule</th>
                <th className="number">From it</th>
                <th className="number">To it</th>
                <th>Message</th>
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

function Apps({ device }: { device: DeviceData }) {
  const fromTls = fingerprintApps(device);
  return (
    <Box title="Apps">
      <h4>Named by Snort&apos;s App ID</h4>
      {device.apps.length ? (
        <ul className="device-apps">
          {device.apps.map((app) => (
            <li key={app.name}>
              <strong>{app.name}</strong> <span className="muted">
                {count(app.alerts)} alert{app.alerts === 1 ? "" : "s"}
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">None in this time.</p>
      )}
      <h4>Programs named by its TLS fingerprints</h4>
      {fromTls.programs.length ? (
        <ul className="device-apps">
          {fromTls.programs.map((app) => (
            <li key={app.name}>
              <strong>{app.name}</strong> <span className="muted">
                {count(app.connections)} connection{app.connections === 1 ? "" : "s"}
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="muted">None in this time.</p>
      )}
      <h4>Services its TLS connections went to</h4>
      {fromTls.services.length ? <p>{fromTls.services.join(" · ")}</p> : <p className="muted">None in this time.</p>}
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
  const { data, error } = useApi<DevicePage>("/device", { address, length }, onUnauthorized, REFRESH_MS);
  const now = useNow();
  const device = data?.device ?? null;
  const devices = data?.devices ?? [];
  const totals = device ? byEngine(device.totals) : [];
  const sum = (key: "alerts" | "from" | "to") => totals.reduce((total, [, value]) => total + value[key], 0);
  const both = totals.length > 1;
  const connections = device?.fingerprints.reduce((total, row) => total + row.connections, 0) ?? 0;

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
          <div className="tiles">
            <Tile
              label="Alerts"
              value={count(sum("alerts"))}
              details={both ? [totals.map(([engine, value]) => `${NAMES[engine]} ${count(value.alerts)}`).join(" · ")] : []}
            />
            <Tile label="From it" value={count(sum("from"))} />
            <Tile label="To it" value={count(sum("to"))} />
            <Tile
              label="TLS fingerprints"
              value={count(device.fingerprints.length)}
              details={device.fingerprints.length ? [`${count(connections)} connection${connections === 1 ? "" : "s"} in all`] : []}
            />
            <Tile
              label="Last alert"
              value={device.last_ms === null ? "–" : clock(device.last_ms, now)}
              details={device.first_ms === null ? [] : [`first ${clock(device.first_ms, now)}`]}
            />
          </div>
          <div className="device-boxes">
            <Activity device={device} page={data} />
            <Peers device={device} />
            <Apps device={device} />
            <Alerts device={device} range={rangeFor(data.end_ms - data.start_ms, options.time_ranges)} onShowAlerts={onShowAlerts} />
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
