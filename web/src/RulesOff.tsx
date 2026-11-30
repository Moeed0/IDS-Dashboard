// The rules turned off from the dashboard (/rules-off): the list, refreshed,
// the ticks and unticks waiting for Apply, and the bar that applies them
// all at once, for the Overview's top rules and the Rules page.
import { useState } from "react";
import {
  applyRulesOff,
  errorText,
  isTicked,
  ruleKey,
  useApi,
  type Engine,
  type RuleChange,
  type RulesOff,
} from "./api";

// The rules ticked as false positives are fetched this often, to show
// when the engines have taken them.
export const RULES_OFF_REFRESH_MS = 5_000;
// Waiting this long for the engines suggests root's ids-rules-off isn't
// installed.
export const RULES_OFF_SLOW_MS = 5 * 60 * 1000;

export type Ticking = {
  data: RulesOff | null;
  error: string;
  /** The ticks and unticks waiting for Apply, by ruleKey. */
  pending: Map<string, RuleChange>;
  /** Whether a rule shows ticked: as changed, else as saved. */
  shownOff: (rule: { engine: Engine; gid: number; sid: number }) => boolean;
  /** Ticks or unticks a rule: a change waiting for Apply, or none when it
   * is back as saved. */
  toggle: (rule: Omit<RuleChange, "off">, off: boolean) => void;
  apply: () => void;
  cancel: () => void;
  applying: boolean;
};

/** The rules ticked as false positives: the list, refreshed, the ticks and
 * unticks waiting for Apply, and Apply, whose answer shows at once. */
export function useRulesOff(onUnauthorized: () => void): Ticking {
  const fetched = useApi<RulesOff>("/rules-off", {}, onUnauthorized, RULES_OFF_REFRESH_MS);
  const [saved, setSaved] = useState<{ data: RulesOff; at: number } | null>(null);
  const [pending, setPending] = useState<Map<string, RuleChange>>(new Map());
  const [applying, setApplying] = useState(false);
  const [error, setError] = useState("");
  const data = saved && (!fetched.receivedMs || saved.at >= fetched.receivedMs) ? saved.data : fetched.data;
  const shownOff: Ticking["shownOff"] = (rule) => pending.get(ruleKey(rule))?.off ?? isTicked(rule, data);
  const toggle: Ticking["toggle"] = (rule, off) =>
    setPending((previous) => {
      const next = new Map(previous);
      if (off === isTicked(rule, data)) next.delete(ruleKey(rule));
      else next.set(ruleKey(rule), { ...rule, off });
      return next;
    });
  const apply = () => {
    if (!pending.size || applying) return;
    setError("");
    setApplying(true);
    applyRulesOff([...pending.values()])
      .then((answer) => {
        setSaved({ data: answer, at: Date.now() });
        setPending(new Map());
      })
      .catch((reason: unknown) => setError(errorText(reason)))
      .finally(() => setApplying(false));
  };
  const cancel = () => setPending(new Map());
  return { data, error: error || fetched.error, pending, shownOff, toggle, apply, cancel, applying };
}

/** What an Apply will do: "Turn off 2 rules, turn 1 rule back on". */
export function changeWords(off: number, on: number): string {
  const rules = (n: number) => `${n} rule${n === 1 ? "" : "s"}`;
  const text = [off ? `turn off ${rules(off)}` : "", on ? `turn ${rules(on)} back on` : ""].filter(Boolean).join(", ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** The changes waiting for Apply, at the bottom of the screen. */
export function ApplyBar({ ticking }: { ticking: Ticking }) {
  const changes = [...ticking.pending.values()];
  if (!changes.length) return null;
  const off = changes.filter((change) => change.off).length;
  const on = changes.length - off;
  return (
    <>
      {/* Room under the page, so the bar never hides its end. */}
      <div className="apply-room" />
      <div className="apply-bar" role="region" aria-label="Rule changes waiting">
      <span>
        {changeWords(off, on)}
        <span className="muted"> · each engine reloads once</span>
      </span>
      <button type="button" className="primary" disabled={ticking.applying} onClick={ticking.apply}>
        {ticking.applying ? "Applying…" : "Apply"}
      </button>
      <button type="button" disabled={ticking.applying} onClick={ticking.cancel}>
        Cancel
      </button>
      </div>
    </>
  );
}

// What a change waiting for Apply will do.
export const CHANGE_WORDS: Record<string, string> = { true: "Off at Apply", false: "On at Apply" };

export const OFF_WORDS = {
  off: "Off",
  applying: "Turning off…",
  error: "Not turned off",
  restoring: "Turning back on…",
};
