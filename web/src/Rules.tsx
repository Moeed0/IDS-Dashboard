// Every rule both engines load (GET /rules), a page at a time, chosen by
// category, classtype, protocol, severity, what it names (a CVE or MITRE
// technique), whether it has raised alerts and whether it is on, the most
// alerts first: ticked while it is on. Untick a rule and press Apply to turn
// it off in its engine; tick it again to turn it back on (ids/rule_list.py,
// ids/rules_off.py).
import { useEffect, useState } from "react";
import { EngineIcon, SEVERITY_WORDS, SeverityCircles } from "./AlertExplorer";
import { count, NAMES, offState, ruleKey, useApi, type Engine, type ListedRule, type Options, type RuleListPage } from "./api";
import { ApplyBar, CHANGE_WORDS, OFF_WORDS, useRulesOff, type Ticking } from "./RulesOff";

const PAGE_SIZES = [100, 1000];
// How long typing waits before searching.
const SEARCH_WAIT_MS = 400;

/** "116:414:1", or "116:414" without a revision. */
export function listedRuleName(rule: ListedRule): string {
  return [rule.gid, rule.sid, rule.rev].filter((part) => part !== null).join(":");
}

type Filters = {
  engine: string;
  category: string;
  classtype: string;
  protocol: string;
  severity: string;
  linked: string;
  fired: string;
  state: string;
  search: string;
  sort: string;
  page_size: number;
};
const NO_FILTERS: Filters = {
  engine: "",
  category: "",
  classtype: "",
  protocol: "",
  severity: "",
  linked: "",
  fired: "",
  state: "",
  search: "",
  // The rules that raised the most alerts first; "" is by rule.
  sort: "alerts",
  page_size: PAGE_SIZES[0],
};

/** A filter's list: each choice with how many rules the other filters leave
 * it, and the chosen one even when they leave it none. */
function Counted({
  label,
  any,
  value,
  items,
  onChoose,
}: {
  label: string;
  any: string;
  value: string;
  items: { name: string; count: number }[] | undefined;
  onChoose: (value: string) => void;
}) {
  return (
    <label>
      {label}
      <select value={value} onChange={(event) => onChoose(event.target.value)}>
        <option value="">{any}</option>
        {value && !items?.some((item) => item.name === value) && <option value={value}>{value}</option>}
        {items?.map((item) => (
          <option key={item.name} value={item.name}>
            {`${item.name} (${count(item.count)})`}
          </option>
        ))}
      </select>
    </label>
  );
}

/** What a rule names: its CVEs and MITRE techniques, for its tooltip. */
function named(rule: ListedRule): string {
  return [rule.message, rule.classtype, ...(rule.cves ?? []), ...(rule.mitre ?? [])].filter(Boolean).join(" · ");
}

function RuleRow({ rule, ticking }: { rule: ListedRule; ticking: Ticking }) {
  const key = { engine: rule.engine, gid: rule.gid, sid: rule.sid };
  const change = ticking.pending.get(ruleKey(key));
  const state = ticking.data ? offState(key, ticking.data) : null;
  // Ticked while on: as changed, else as saved.
  const on = !ticking.shownOff(key);
  const name = listedRuleName(rule);
  return (
    <tr className={!on && !change ? "ruled-off" : undefined}>
      <td className="tick">
        {ticking.data?.enabled && (
          <input
            type="checkbox"
            checked={on}
            title={change ? CHANGE_WORDS[String(change.off)] : on ? "On: untick to turn it off" : "Off: tick to turn it back on"}
            aria-label={`${NAMES[rule.engine]} ${name} on`}
            onChange={(event) =>
              ticking.toggle(
                { ...key, message: rule.message ?? "", rule: `${rule.gid}:${rule.sid}` },
                !event.target.checked,
              )
            }
          />
        )}
      </td>
      <td className="engine">
        <EngineIcon engine={rule.engine} />
      </td>
      <td className="rule" title="GID:SID:Rev">
        {name}
      </td>
      <td className="severity">
        <SeverityCircles severity={rule.severity} />
      </td>
      <td className="protocol">
        {rule.protocol}
        {rule.builtin && <span className="muted"> built-in</span>}
      </td>
      <td className="alerts" title={rule.alerts ? `${count(rule.alerts)} stored alerts` : "No stored alerts"}>
        {rule.alerts ? count(rule.alerts) : <span className="muted">–</span>}
      </td>
      <td className="message" title={named(rule)}>
        {change ? (
          <span className="off-state waiting">{CHANGE_WORDS[String(change.off)]}</span>
        ) : (
          state && <span className={`off-state ${state}`}>{OFF_WORDS[state]}</span>
        )}
        {rule.message}
        {[...(rule.cves ?? []), ...(rule.mitre ?? [])].map((id) => (
          <span key={id} className="rule-id">
            {id}
          </span>
        ))}
      </td>
    </tr>
  );
}

export function Rules({ options, onUnauthorized }: { options: Options; onUnauthorized: () => void }) {
  const ticking = useRulesOff(onUnauthorized);
  const [filters, setFilters] = useState<Filters>(NO_FILTERS);
  const [page, setPage] = useState(1);
  const [typed, setTyped] = useState("");
  const choose = (changes: Partial<Filters>) => {
    setFilters((previous) => ({ ...previous, ...changes }));
    setPage(1);
  };
  // The search waits for a pause in the typing.
  useEffect(() => {
    if (typed === filters.search) return;
    const timer = window.setTimeout(() => choose({ search: typed }), SEARCH_WAIT_MS);
    return () => window.clearTimeout(timer);
  }, [typed, filters.search]);
  // The list again once an Apply is saved, for the On / Off filter.
  const savedAt = ticking.data?.rules.map(ruleKey).join(",") ?? "";
  const { data, error } = useApi<RuleListPage>(
    "/rules",
    {
      engine: filters.engine || undefined,
      category: filters.category || undefined,
      classtype: filters.classtype || undefined,
      protocol: filters.protocol || undefined,
      severity: filters.severity || undefined,
      linked: filters.linked || undefined,
      fired: filters.fired || undefined,
      state: filters.state || undefined,
      search: filters.search || undefined,
      sort: filters.sort || undefined,
      page,
      page_size: filters.page_size,
      saved: filters.state ? savedAt : undefined,
    },
    onUnauthorized,
  );
  const engines = options.engines as Engine[];
  const first = data ? (data.page - 1) * data.page_size + 1 : 0;

  return (
    <section className="rules-page">
      <h2>Rules</h2>
      <p className="muted">
        Every rule Snort and Suricata load{data?.enabled && ` (${count(data.rules)})`}, each ticked while it is on.
        Untick a rule and press Apply to turn it off in its engine; tick it again to turn it back on. Each engine
        reloads once for all the changes in an Apply (Suricata in about 2 minutes, Snort in about 30 seconds), and
        keeps capturing meanwhile.
        {data?.enabled && ` ${count(data.off_count)} turned off.`}
      </p>
      <div className="filters">
        {engines.length > 1 && (
          <label>
            Engine
            <select value={filters.engine} onChange={(event) => choose({ engine: event.target.value })}>
              <option value="">Both engines</option>
              {engines.map((engine) => (
                <option key={engine} value={engine}>
                  {NAMES[engine]}
                </option>
              ))}
            </select>
          </label>
        )}
        <Counted
          label="Category"
          any="Any category"
          value={filters.category}
          items={data?.categories}
          onChoose={(category) => choose({ category })}
        />
        <Counted
          label="Classtype"
          any="Any classtype"
          value={filters.classtype}
          items={data?.classtypes}
          onChoose={(classtype) => choose({ classtype })}
        />
        <Counted
          label="Protocol"
          any="Any protocol"
          value={filters.protocol}
          items={data?.protocols}
          onChoose={(protocol) => choose({ protocol })}
        />
        <label>
          Severity
          <select value={filters.severity} onChange={(event) => choose({ severity: event.target.value })}>
            <option value="">Any severity</option>
            {(data?.severities ?? []).map((item) => (
              <option key={item.severity} value={item.severity}>
                {`${item.severity}: ${SEVERITY_WORDS[item.severity] ?? ""} (${count(item.count)})`}
              </option>
            ))}
          </select>
        </label>
        <label>
          Names
          <select value={filters.linked} onChange={(event) => choose({ linked: event.target.value })}>
            <option value="">Anything</option>
            <option value="cve">{`A CVE${data?.linked_counts ? ` (${count(data.linked_counts.cve)})` : ""}`}</option>
            <option value="mitre">
              {`A MITRE technique${data?.linked_counts ? ` (${count(data.linked_counts.mitre)})` : ""}`}
            </option>
          </select>
        </label>
        <label>
          Alerts
          <select value={filters.fired} onChange={(event) => choose({ fired: event.target.value })}>
            <option value="">Raised or not</option>
            <option value="yes">{`Raised alerts${data?.fired_counts ? ` (${count(data.fired_counts.yes)})` : ""}`}</option>
            <option value="no">{`None yet${data?.fired_counts ? ` (${count(data.fired_counts.no)})` : ""}`}</option>
          </select>
        </label>
        <label>
          On / off
          <select value={filters.state} onChange={(event) => choose({ state: event.target.value })}>
            <option value="">On and off</option>
            <option value="on">On</option>
            <option value="off">Turned off</option>
          </select>
        </label>
        <label className="grow">
          Search
          <input
            type="search"
            value={typed}
            placeholder="Message, SID, GID:SID, CVE or T-number"
            onChange={(event) => setTyped(event.target.value)}
          />
        </label>
        <label>
          Sort
          <select value={filters.sort} onChange={(event) => choose({ sort: event.target.value })}>
            <option value="">By rule</option>
            <option value="alerts">Most alerts</option>
          </select>
        </label>
        <label>
          Per page
          <select value={filters.page_size} onChange={(event) => choose({ page_size: Number(event.target.value) })}>
            {PAGE_SIZES.map((size) => (
              <option key={size} value={size}>
                {size}
              </option>
            ))}
          </select>
        </label>
        <button
          type="button"
          onClick={() => {
            setTyped("");
            choose(NO_FILTERS);
          }}
        >
          Clear
        </button>
      </div>
      {(error || data?.error || ticking.error) && <p className="error">{error || data?.error || ticking.error}</p>}
      {data && !data.enabled && !data.error && <p className="muted">There is no rule list on this machine.</p>}
      {data?.enabled && (
        <div className="panel">
          <div className="panel-head">
            <h3>
              {count(data.total)} rule{data.total === 1 ? "" : "s"}
              {data.total < data.rules && <span className="muted"> of {count(data.rules)}</span>}
            </h3>
            {data.pages > 1 && (
              <div className="pager">
                <span className="muted">
                  {count(first)}–{count(first + data.rows.length - 1)} · page {count(data.page)} of {count(data.pages)}
                </span>
                <button type="button" title="The first page" disabled={data.page <= 1} onClick={() => setPage(1)}>
                  «
                </button>
                <button type="button" title="The page before" disabled={data.page <= 1} onClick={() => setPage(data.page - 1)}>
                  ‹
                </button>
                <button type="button" title="The next page" disabled={data.page >= data.pages} onClick={() => setPage(data.page + 1)}>
                  ›
                </button>
                <button type="button" title="The last page" disabled={data.page >= data.pages} onClick={() => setPage(data.pages)}>
                  »
                </button>
              </div>
            )}
          </div>
          {!data.total && <p className="muted">No rule matches.</p>}
          {data.total > 0 && (
            <div className="table-wrap">
              <table className="rule-list">
                <thead>
                  <tr>
                    <th className="tick" title="Ticked: on. Untick and Apply to turn it off">
                      On
                    </th>
                    <th className="engine">Engine</th>
                    <th className="rule" title="GID:SID:Rev">
                      Rule
                    </th>
                    <th className="severity" title="Filled circles: 3 is severity 1 (the most severe)">
                      Severity
                    </th>
                    <th className="protocol">Protocol</th>
                    <th className="alerts" title="How many stored alerts it has raised">
                      Alerts
                    </th>
                    <th>Message</th>
                  </tr>
                </thead>
                <tbody>
                  {data.rows.map((rule) => (
                    <RuleRow key={ruleKey(rule)} rule={rule} ticking={ticking} />
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
      <ApplyBar ticking={ticking} />
    </section>
  );
}
