import { useCallback, useEffect, useState } from "react";
import { AlertExplorer } from "./AlertExplorer";
import { Devices } from "./Devices";
import { Overview } from "./Overview";
import { Rules } from "./Rules";
import { StatusNote, StatusPanel, StatusStrip } from "./StatusPanel";
import { TlsFingerprints } from "./TlsFingerprints";
import { Unauthorized, engineNames, errorText, getJson, setToken, useApi, type Options, type Status } from "./api";
import type { SearchRequest } from "./AlertExplorer";

type Page = "overview" | "alerts" | "devices" | "fingerprints" | "rules";
const PAGES: { key: Page; label: string }[] = [
  { key: "overview", label: "Overview" },
  { key: "alerts", label: "Alert Explorer" },
  { key: "devices", label: "Devices" },
  { key: "fingerprints", label: "TLS Fingerprints" },
  { key: "rules", label: "Rules" },
];

/** The page the address names (#alerts, #devices, #fingerprints, #rules;
 * anything else is the Overview), so that a reload, the Back button and a
 * bookmark keep it. */
export function pageFromHash(hash: string): Page {
  const key = hash.replace(/^#/, "");
  return PAGES.find((item) => item.key === key)?.key ?? "overview";
}

/** The address of a page: the Overview's has no #. */
export function pageAddress(page: Page, { pathname, search }: { pathname: string; search: string }): string {
  return page === "overview" ? `${pathname}${search}` : `#${page}`;
}

/** The page shown, kept in the address: each change a step in the browser's
 * history, and Back and Forward show the page of their step. */
function usePage(): [Page, (page: Page) => void] {
  const [page, setPage] = useState<Page>(() => pageFromHash(window.location.hash));
  useEffect(() => {
    const onMove = () => setPage(pageFromHash(window.location.hash));
    window.addEventListener("popstate", onMove);
    window.addEventListener("hashchange", onMove);
    return () => {
      window.removeEventListener("popstate", onMove);
      window.removeEventListener("hashchange", onMove);
    };
  }, []);
  const show = useCallback((next: Page) => {
    if (next !== pageFromHash(window.location.hash)) {
      window.history.pushState(null, "", pageAddress(next, window.location));
    }
    setPage(next);
  }, []);
  return [page, show];
}

export default function App() {
  const [page, setPage] = usePage();
  // A rule clicked on the Overview, for the Alert Explorer's search.
  const [searchRequest, setSearchRequest] = useState<SearchRequest | null>(null);
  const showAlerts = useCallback((request: Omit<SearchRequest, "at">) => {
    setSearchRequest({ ...request, at: Date.now() });
    setPage("alerts");
  }, []);
  const searchAlerts = useCallback((text: string) => showAlerts({ text }), [showAlerts]);
  // Asked for only when the API answers 401: with IDS_API_REQUIRE_TOKEN=false
  // it lets every browser in.
  const [needsToken, setNeedsToken] = useState(false);
  const [options, setOptions] = useState<Options | null>(null);
  const [error, setError] = useState("");
  const onUnauthorized = useCallback(() => setNeedsToken(true), []);

  useEffect(() => {
    if (needsToken) return;
    const controller = new AbortController();
    getJson<Options>("/options", {}, controller.signal)
      .then((loaded) => {
        setOptions(loaded);
        setError("");
      })
      .catch((reason: unknown) => {
        if (reason instanceof Unauthorized) setNeedsToken(true);
        else if (!(reason instanceof DOMException && reason.name === "AbortError")) setError(errorText(reason));
      });
    return () => controller.abort();
  }, [needsToken]);

  if (needsToken) return <TokenForm onSaved={() => setNeedsToken(false)} />;
  // Nothing until the API first answers, so the token box does not follow a
  // flash of the screens.
  if (!options && !error) return null;

  return (
    <div className="app">
      <header>
        <h1>{options ? `${engineNames(options.engines)} IDS` : "IDS"}</h1>
        <nav>
          {PAGES.map((item) => (
            <button
              key={item.key}
              type="button"
              className={item.key === page ? "current" : undefined}
              onClick={() => setPage(item.key)}
            >
              {item.label}
            </button>
          ))}
        </nav>
      </header>
      {options ? (
        <Screens
          page={page}
          options={options}
          onUnauthorized={onUnauthorized}
          onSearch={searchAlerts}
          onShowAlerts={showAlerts}
          searchRequest={searchRequest}
        />
      ) : (
        <div className="layout">
          <main>{error && <p className="error">{error}</p>}</main>
        </div>
      )}
    </div>
  );
}

/** The screen: the Overview with the status strip over it and the panel
 * beside it, and the Alert Explorer over the whole width, where only a
 * problem is said (in a line over it). All show what /status says. */
function Screens({
  page,
  options,
  onUnauthorized,
  onSearch,
  onShowAlerts,
  searchRequest,
}: {
  page: Page;
  options: Options;
  onUnauthorized: () => void;
  onSearch: (text: string) => void;
  onShowAlerts: (request: Omit<SearchRequest, "at">) => void;
  searchRequest: SearchRequest | null;
}) {
  const status = useApi<Status>("/status", {}, onUnauthorized, 10_000);
  return (
    <div className={page === "overview" ? "layout" : "layout whole"}>
      <main>
        {page === "overview" && (
          <>
            <StatusStrip status={status} />
            <Overview options={options} onUnauthorized={onUnauthorized} onSearch={onSearch} />
          </>
        )}
        {page === "alerts" && (
          <>
            <StatusNote status={status} />
            <AlertExplorer options={options} onUnauthorized={onUnauthorized} searchRequest={searchRequest} />
          </>
        )}
        {page === "devices" && (
          <>
            <StatusNote status={status} />
            <Devices options={options} onUnauthorized={onUnauthorized} onShowAlerts={onShowAlerts} />
          </>
        )}
        {page === "rules" && (
          <>
            <StatusNote status={status} />
            <Rules options={options} onUnauthorized={onUnauthorized} />
          </>
        )}
        {page === "fingerprints" && (
          <>
            <StatusNote status={status} />
            <TlsFingerprints onUnauthorized={onUnauthorized} />
          </>
        )}
      </main>
      {page === "overview" && <StatusPanel status={status} />}
    </div>
  );
}

function TokenForm({ onSaved }: { onSaved: () => void }) {
  const [value, setValue] = useState("");
  return (
    <form
      className="token"
      onSubmit={(event) => {
        event.preventDefault();
        setToken(value.trim());
        onSaved();
      }}
    >
      <h1>Snort + Suricata IDS</h1>
      <label>
        API token
        {/* Shown as typed, and not changed by the keyboard: it is typed by hand. */}
        <input
          type="text"
          autoCapitalize="none"
          autoComplete="off"
          autoCorrect="off"
          spellCheck={false}
          placeholder="xxxx-xxxx-xxxx-xxxx"
          value={value}
          onChange={(event) => setValue(event.target.value)}
          autoFocus
        />
      </label>
      <button type="submit" className="primary" disabled={!value.trim()}>
        Save
      </button>
      <p className="muted">IDS_API_TOKEN in .env on the IDS machine.</p>
    </form>
  );
}
