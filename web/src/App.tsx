import { useCallback, useEffect, useMemo, useState } from "react";
import { useMsal } from "@azure/msal-react";
import { apiFetch } from "./api";
import { apiRequest, requireAuth } from "./authConfig";
import type { IPublicClientApplication } from "@azure/msal-browser";

type Resolver = {
  id: string;
  label: string;
  /** Same value across transports → one UI row (optional). */
  ui_group?: string;
  /** Row title when `ui_group` is set (optional; any member may set it). */
  group_label?: string;
  address: string;
  /** Allowed query protocols when set; otherwise inferred from `address`. */
  protocols?: string[];
  visibility: string;
  tags?: string[];
};

type ResolverGroup = {
  key: string;
  label: string;
  members: Resolver[];
};

function resolverGroupKey(r: Resolver): string {
  const g = r.ui_group?.trim();
  return g || r.id;
}

function groupLabelFromMembers(members: Resolver[]): string {
  for (const m of members) {
    const gl = m.group_label?.trim();
    if (gl) return gl;
  }
  return members[0]?.label ?? members[0]?.id ?? "?";
}

function unionProtocolsForGroup(members: Resolver[]): string[] {
  const set = new Set<string>();
  for (const m of members) {
    for (const p of effectiveProtocolsForResolver(m)) set.add(p);
  }
  return Array.from(set).sort();
}

function groupSupportsProtocol(members: Resolver[], protocol: string): boolean {
  return members.some((m) => resolverSupportsProtocol(m, protocol));
}

function pickMemberForProtocol(members: Resolver[], protocol: string): Resolver | undefined {
  for (const m of members) {
    if (resolverSupportsProtocol(m, protocol)) return m;
  }
  return undefined;
}

function buildResolverGroups(list: Resolver[]): ResolverGroup[] {
  const order: string[] = [];
  const map = new Map<string, Resolver[]>();
  for (const r of list) {
    const k = resolverGroupKey(r);
    if (!map.has(k)) {
      order.push(k);
      map.set(k, []);
    }
    map.get(k)!.push(r);
  }
  return order.map((key) => {
    const members = map.get(key)!;
    return { key, label: groupLabelFromMembers(members), members };
  });
}

function migrateSelectionToGroupKeys(prev: string[], resolvers: Resolver[]): string[] {
  const groups = buildResolverGroups(resolvers);
  const keys = new Set(groups.map((g) => g.key));
  const idToKey = new Map(resolvers.map((r) => [r.id, resolverGroupKey(r)]));
  const out: string[] = [];
  for (const p of prev) {
    if (keys.has(p)) out.push(p);
    else if (idToKey.has(p)) out.push(idToKey.get(p)!);
  }
  return Array.from(new Set(out));
}

function effectiveProtocolsForResolver(r: Resolver): string[] {
  const addr = r.address.trim().toLowerCase();
  if (r.protocols && r.protocols.length > 0) {
    const seen = new Set<string>();
    const out: string[] = [];
    for (let p of r.protocols) {
      let x = p.trim().toLowerCase();
      if (x === "https") x = "doh";
      if (!x || seen.has(x)) continue;
      seen.add(x);
      out.push(x);
    }
    return out;
  }
  if (addr.startsWith("https://")) return ["doh"];
  return ["udp", "tcp", "auto"];
}

function resolverSupportsProtocol(r: Resolver, protocol: string): boolean {
  const eff = effectiveProtocolsForResolver(r);
  const set = new Set(eff.map((x) => x.toLowerCase()));
  const p = protocol.trim().toLowerCase();
  const has = (s: string) => set.has(s);
  switch (p) {
    case "auto":
      return has("auto") || (has("udp") && has("tcp"));
    case "udp":
      return has("udp") || has("auto");
    case "tcp":
      return has("tcp") || has("auto");
    case "doh":
    case "dot":
    case "doq":
      return has(p);
    default:
      return false;
  }
}

type MsgFlags = {
  qr?: boolean;
  aa?: boolean;
  tc?: boolean;
  rd?: boolean;
  ra?: boolean;
  ad?: boolean;
  cd?: boolean;
};

type EDNSOptionFlags = {
  has_nsid?: boolean;
  has_cookie?: boolean;
  has_client_subnet?: boolean;
  has_ede?: boolean;
  has_padding?: boolean;
  has_expire?: boolean;
  has_tcp_keepalive?: boolean;
};

type EDNSOptionRow = {
  code: number;
  code_name?: string;
  summary?: string;
  raw_hex?: string;
};

type EDNSReport = {
  udp_payload_size?: number;
  version?: number;
  do?: boolean;
  z?: number;
  extended_rcode_bits?: number;
  option_flags?: EDNSOptionFlags;
  options?: EDNSOptionRow[];
};

type QuestionRow = { name?: string; type?: string; class?: string };
type AnswerRow = Record<string, unknown>;

type QueryResult = {
  question?: QuestionRow[];
  answer?: AnswerRow[];
  authority?: AnswerRow[];
  additional?: AnswerRow[];
  response_code?: string;
  response_code_value?: number;
  flags?: MsgFlags;
  edns?: EDNSReport;
  dig_text?: string;
};

type CatalogSite = {
  id: string;
  label: string;
  ok?: boolean;
  error?: string;
  resolvers?: Resolver[];
};

function findResolverInCatalog(catalog: CatalogSite[], id: string): Resolver | undefined {
  for (const s of catalog) {
    const r = s.resolvers?.find((x) => x.id === id);
    if (r) return r;
  }
  return undefined;
}

function hubUniqueResolversFromCatalog(catalog: CatalogSite[]): Resolver[] {
  const byId = new Map<string, Resolver>();
  for (const s of catalog) {
    for (const r of s.resolvers ?? []) {
      if (r.id && !byId.has(r.id)) byId.set(r.id, r);
    }
  }
  return Array.from(byId.values());
}

type HubSiteResult = {
  id: string;
  label?: string;
  error?: string;
  results?: Array<{ resolver_id: string; label?: string; result?: QueryResult; error?: string }>;
};

export default function App() {
  if (requireAuth) {
    return <AppAuthenticated />;
  }
  return <AppBody msal={null} />;
}

function AppAuthenticated() {
  const { instance } = useMsal();
  return <AppBody msal={instance} />;
}

function AppBody({ msal }: { msal: IPublicClientApplication | null }) {
  const login = useCallback(() => {
    if (msal && apiRequest.scopes.length > 0) {
      void msal.loginRedirect({ scopes: apiRequest.scopes });
    }
  }, [msal]);

  const [resolvers, setResolvers] = useState<Resolver[]>([]);
  const [err, setErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [selGroups, setSelGroups] = useState<string[]>([]);
  const [name, setName] = useState("example.com");
  const [qtype, setQtype] = useState("A");
  const [qclass, setQclass] = useState("IN");
  const [protocol, setProtocol] = useState("auto");
  const [cd, setCd] = useState(false);
  const [raw, setRaw] = useState("");
  const [tab, setTab] = useState<"table" | "json" | "dig">("table");

  const [lgMode, setLgMode] = useState<"local" | "hub">("local");
  const [hubAvailable, setHubAvailable] = useState(false);
  const [hubCatalog, setHubCatalog] = useState<CatalogSite[]>([]);
  const [hubCatalogErr, setHubCatalogErr] = useState<string | null>(null);
  const [selVantages, setSelVantages] = useState<string[]>([]);
  const [selHubGroups, setSelHubGroups] = useState<string[]>([]);
  const [hubRaw, setHubRaw] = useState("");
  const [hubLoading, setHubLoading] = useState(false);
  const [hubTab, setHubTab] = useState<"matrix" | "json">("matrix");

  const localResolverGroups = useMemo(() => buildResolverGroups(resolvers), [resolvers]);

  const hubResolverGroups = useMemo(() => buildResolverGroups(hubUniqueResolversFromCatalog(hubCatalog)), [hubCatalog]);

  const localResolverProtocolBlocked = useMemo(() => {
    const names: string[] = [];
    for (const k of selGroups) {
      const g = localResolverGroups.find((x) => x.key === k);
      if (!g || !groupSupportsProtocol(g.members, protocol)) names.push(g?.label ?? k);
    }
    return names;
  }, [selGroups, localResolverGroups, protocol]);

  const hubResolverProtocolBlocked = useMemo(() => {
    const names: string[] = [];
    for (const k of selHubGroups) {
      const g = hubResolverGroups.find((x) => x.key === k);
      if (!g || !groupSupportsProtocol(g.members, protocol)) names.push(g?.label ?? k);
    }
    return names;
  }, [selHubGroups, hubResolverGroups, protocol]);

  const localResolverIdsForQuery = useMemo(() => {
    return selGroups
      .map((gk) => {
        const g = localResolverGroups.find((x) => x.key === gk);
        return g ? pickMemberForProtocol(g.members, protocol)?.id : undefined;
      })
      .filter((x): x is string => Boolean(x));
  }, [selGroups, localResolverGroups, protocol]);

  const hubResolverIdsForQuery = useMemo(() => {
    return selHubGroups
      .map((gk) => {
        const g = hubResolverGroups.find((x) => x.key === gk);
        return g ? pickMemberForProtocol(g.members, protocol)?.id : undefined;
      })
      .filter((x): x is string => Boolean(x));
  }, [selHubGroups, hubResolverGroups, protocol]);

  const loadResolvers = useCallback(async () => {
    setErr(null);
    const res = await apiFetch("/api/v1/resolvers", { method: "GET" }, msal);
    if (!res.ok) {
      const t = await res.text();
      setErr(`${res.status} ${t}`);
      return;
    }
    const j = (await res.json()) as { resolvers: Resolver[] };
    const list = j.resolvers ?? [];
    setResolvers(list);
    setSelGroups((prev) => {
      if (prev.length > 0) return migrateSelectionToGroupKeys(prev, list);
      const groups = buildResolverGroups(list);
      return groups[0] ? [groups[0].key] : [];
    });
  }, [msal]);

  useEffect(() => {
    void loadResolvers();
  }, [loadResolvers]);

  const loadHubCatalog = useCallback(async () => {
    setHubCatalogErr(null);
    const res = await apiFetch("/api/v1/vantages/catalog", { method: "GET" }, msal);
    if (res.status === 404) {
      setHubAvailable(false);
      setHubCatalog([]);
      setSelVantages([]);
      setSelHubGroups([]);
      return;
    }
    if (!res.ok) {
      const t = await res.text();
      setHubCatalogErr(`${res.status} ${t}`);
      setHubAvailable(false);
      return;
    }
    const j = (await res.json()) as { sites?: CatalogSite[] };
    const sites = (j.sites ?? []).map((s) => ({
      ...s,
      resolvers: Array.isArray(s.resolvers) ? s.resolvers : [],
    }));
    setHubCatalog(sites);
    setHubAvailable(sites.length > 0);
    const okIds = sites.filter((s) => s.ok !== false && !s.error).map((s) => s.id);
    setSelVantages(okIds);
    const uniq = hubUniqueResolversFromCatalog(sites);
    const groups = buildResolverGroups(uniq);
    setSelHubGroups(groups.map((g) => g.key).sort());
  }, [msal]);

  useEffect(() => {
    void loadHubCatalog();
  }, [loadHubCatalog]);

  const run = async () => {
    setLoading(true);
    setErr(null);
    setRaw("");
    try {
      const res = await apiFetch(
        "/api/v1/query",
        {
          method: "POST",
          body: JSON.stringify({
            resolver_ids: localResolverIdsForQuery,
            name,
            type: qtype,
            class: qclass,
            protocol,
            include_dig_text: true,
            cd,
          }),
        },
        msal,
      );
      const text = await res.text();
      setRaw(text);
      if (!res.ok) setErr(`${res.status}: ${text}`);
    } catch (e) {
      setErr(String(e));
    } finally {
      setLoading(false);
    }
  };

  const runHubMatrix = async () => {
    setHubLoading(true);
    setHubCatalogErr(null);
    setHubRaw("");
    try {
      const res = await apiFetch(
        "/api/v1/vantages/query",
        {
          method: "POST",
          body: JSON.stringify({
            vantage_ids: selVantages,
            resolver_ids: hubResolverIdsForQuery,
            name,
            type: qtype,
            class: qclass,
            protocol,
            include_dig_text: true,
            cd,
          }),
        },
        msal,
      );
      const text = await res.text();
      setHubRaw(text);
      if (!res.ok) setHubCatalogErr(`${res.status}: ${text}`);
    } catch (e) {
      setHubCatalogErr(String(e));
    } finally {
      setHubLoading(false);
    }
  };

  let parsed: { results?: Array<{ resolver_id: string; label?: string; result?: QueryResult; error?: string }> } = {};
  try {
    if (raw) parsed = JSON.parse(raw) as typeof parsed;
  } catch {
    /* empty */
  }

  let hubParsed: { sites?: HubSiteResult[] } = {};
  try {
    if (hubRaw) hubParsed = JSON.parse(hubRaw) as typeof hubParsed;
  } catch {
    /* empty */
  }

  return (
    <div className="shell">
      <header className="top">
        <div className="brand">
          <span className="brand-mark">◆</span>
          <span>DNS Looking Glass</span>
          <span className="env-pill">lg</span>
        </div>
        <div className="top-meta">
          {requireAuth && (
            <button type="button" className="btn ghost" onClick={login}>
              Sign in (Entra)
            </button>
          )}
        </div>
      </header>

      <main className="main">
        {err && <div className="banner err">{err}</div>}
        {hubCatalogErr && lgMode === "hub" && <div className="banner err">{hubCatalogErr}</div>}

        <section className="panel mode-panel">
          <h2>Mode</h2>
          <div className="mode-row">
            <label className="mode-opt">
              <input type="radio" name="lgmode" checked={lgMode === "local"} onChange={() => setLgMode("local")} />
              <span>This instance</span>
              <span className="muted small">Queries from this server’s egress only.</span>
            </label>
            <label className={`mode-opt ${!hubAvailable ? "disabled" : ""}`}>
              <input
                type="radio"
                name="lgmode"
                checked={lgMode === "hub"}
                disabled={!hubAvailable}
                onChange={() => setLgMode("hub")}
              />
              <span>Multi-site hub</span>
              <span className="muted small">
                {hubAvailable
                  ? "Matrix: egress vantage × resolver (each regional dns-lg)."
                  : "Enable hub.sites in hub config (GET /vantages/catalog returned 404 or empty)."}
              </span>
            </label>
          </div>
        </section>

        <section className="panel">
          <h2>Query</h2>
          <div className="form-grid">
            <label>
              Name
              <input className="inp mono" value={name} onChange={(e) => setName(e.target.value)} />
            </label>
            <label>
              Type
              <input className="inp mono" value={qtype} onChange={(e) => setQtype(e.target.value)} />
            </label>
            <label>
              Class
              <input className="inp mono" value={qclass} onChange={(e) => setQclass(e.target.value)} />
            </label>
            <label>
              Protocol
              <select className="inp mono" value={protocol} onChange={(e) => setProtocol(e.target.value)}>
                <option value="auto">UDP-{'>'}TCP</option>
                <option value="udp">udp</option>
                <option value="tcp">tcp</option>
                <option value="doh">doh</option>
                <option value="dot">dot</option>
                <option value="doq">doq</option>
              </select>
            </label>
            <label className="check">
              <input type="checkbox" checked={cd} onChange={(e) => setCd(e.target.checked)} />
              CD
            </label>
          </div>
        </section>

        {lgMode === "local" ? (
          <>
            <section className="panel">
              <h2>Resolvers</h2>
              <div className="resolver-grid">
                {localResolverGroups.map((g) => {
                  const okProto = groupSupportsProtocol(g.members, protocol);
                  const checked = selGroups.includes(g.key);
                  return (
                    <label
                      key={g.key}
                      className={`resolver-tile ${!okProto ? "proto-off" : ""}`}
                      title={!okProto ? `Not available for protocol “${protocol}”` : undefined}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={!okProto && !checked}
                        onChange={(e) => {
                          if (e.target.checked) setSelGroups((s) => [...s, g.key]);
                          else setSelGroups((s) => s.filter((x) => x !== g.key));
                        }}
                      />
                      <div>
                        <div className="mono">{g.label}</div>
                        <div className="muted small">
                          {unionProtocolsForGroup(g.members).join(", ")} · {g.members[0]?.visibility}
                        </div>
                      </div>
                    </label>
                  );
                })}
              </div>
              <div className="actions">
                <button
                  type="button"
                  className="btn primary"
                  disabled={
                    loading ||
                    selGroups.length === 0 ||
                    localResolverProtocolBlocked.length > 0 ||
                    localResolverIdsForQuery.length !== selGroups.length
                  }
                  title={
                    localResolverProtocolBlocked.length > 0
                      ? `Change protocol or deselect: ${localResolverProtocolBlocked.join(", ")}`
                      : undefined
                  }
                  onClick={() => void run()}
                >
                  {loading ? "Running…" : "Run query"}
                </button>
                <button type="button" className="btn ghost" onClick={() => void loadResolvers()}>
                  Refresh resolvers
                </button>
              </div>
            </section>

            <section className="panel grow">
              <div className="tabs">
                <button type="button" className={tab === "table" ? "tab on" : "tab"} onClick={() => setTab("table")}>
                  Table
                </button>
                <button type="button" className={tab === "json" ? "tab on" : "tab"} onClick={() => setTab("json")}>
                  JSON
                </button>
                <button type="button" className={tab === "dig" ? "tab on" : "tab"} onClick={() => setTab("dig")}>
                  Dig
                </button>
              </div>
              <Results tab={tab} parsed={parsed} raw={raw} />
            </section>
          </>
        ) : (
          <>
            <section className="panel">
              <h2>Egress vantages</h2>
              <p className="muted small" style={{ marginTop: 0 }}>
                Each vantage is a regional dns-lg deployment. Queries run from that region’s source IP toward the resolvers you select below.
              </p>
              <div className="resolver-grid">
                {hubCatalog.map((s) => (
                  <label key={s.id} className={`resolver-tile ${s.ok === false || s.error ? "warn-tile" : ""}`}>
                    <input
                      type="checkbox"
                      checked={selVantages.includes(s.id)}
                      disabled={s.ok === false || Boolean(s.error)}
                      onChange={(e) => {
                        if (e.target.checked) setSelVantages((x) => [...x, s.id]);
                        else setSelVantages((x) => x.filter((id) => id !== s.id));
                      }}
                    />
                    <div>
                      <div className="mono">{s.label}</div>
                      <div className="muted small">{s.id}</div>
                      {s.error && <div className="small err-inline">{s.error}</div>}
                    </div>
                  </label>
                ))}
              </div>
              <div className="actions">
                <button type="button" className="btn ghost" onClick={() => void loadHubCatalog()}>
                  Refresh catalog
                </button>
              </div>
            </section>

            <section className="panel">
              <h2>Resolvers (union across vantages)</h2>
              <p className="muted small" style={{ marginTop: 0 }}>
                Use the same resolver <span className="mono">id</span> in each regional config. Optional <span className="mono">ui_group</span> merges
                rows in this UI.
              </p>
              <div className="resolver-grid">
                {hubResolverGroups.map((g) => {
                  const okProto = groupSupportsProtocol(g.members, protocol);
                  const checked = selHubGroups.includes(g.key);
                  return (
                    <label
                      key={g.key}
                      className={`resolver-tile ${!okProto ? "proto-off" : ""}`}
                      title={!okProto ? `Not available for protocol “${protocol}”` : undefined}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        disabled={!okProto && !checked}
                        onChange={(e) => {
                          if (e.target.checked) setSelHubGroups((x) => [...x, g.key]);
                          else setSelHubGroups((x) => x.filter((k) => k !== g.key));
                        }}
                      />
                      <div>
                        <div className="mono">{g.label}</div>
                        <div className="muted small">{unionProtocolsForGroup(g.members).join(", ")}</div>
                      </div>
                    </label>
                  );
                })}
              </div>
              <div className="actions">
                <button
                  type="button"
                  className="btn primary"
                  disabled={
                    hubLoading ||
                    selVantages.length === 0 ||
                    selHubGroups.length === 0 ||
                    hubResolverProtocolBlocked.length > 0 ||
                    hubResolverIdsForQuery.length !== selHubGroups.length
                  }
                  title={
                    hubResolverProtocolBlocked.length > 0
                      ? `Change protocol or deselect: ${hubResolverProtocolBlocked.join(", ")}`
                      : undefined
                  }
                  onClick={() => void runHubMatrix()}
                >
                  {hubLoading ? "Running…" : "Run matrix query"}
                </button>
              </div>
            </section>

            <section className="panel grow">
              <div className="tabs">
                <button type="button" className={hubTab === "matrix" ? "tab on" : "tab"} onClick={() => setHubTab("matrix")}>
                  Matrix
                </button>
                <button type="button" className={hubTab === "json" ? "tab on" : "tab"} onClick={() => setHubTab("json")}>
                  JSON
                </button>
              </div>
              <HubResults
                tab={hubTab}
                parsed={hubParsed}
                selVantages={selVantages}
                hubColumnResolverIds={hubResolverIdsForQuery}
                hubResolverGroups={hubResolverGroups}
                hubRaw={hubRaw}
                hubCatalog={hubCatalog}
              />
            </section>
          </>
        )}
      </main>
    </div>
  );
}

function vantageLabel(catalog: CatalogSite[], id: string) {
  return catalog.find((s) => s.id === id)?.label ?? id;
}

function resolverLabelFromCatalog(catalog: CatalogSite[], rid: string) {
  for (const s of catalog) {
    const r = s.resolvers?.find((x) => x.id === rid);
    if (r) return r.label;
  }
  return rid;
}

function hubMatrixColumnOrder(
  parsed: { sites?: HubSiteResult[] },
  selVantages: string[],
  fallbackIds: string[],
): string[] {
  const sites = parsed.sites ?? [];
  for (const vid of selVantages) {
    const site = sites.find((s) => s.id === vid);
    const rows = site?.results;
    if (Array.isArray(rows) && rows.length > 0) {
      return rows.map((r) => r.resolver_id);
    }
  }
  return fallbackIds;
}

function matrixColumnHeaderLabel(rid: string, groups: ResolverGroup[], catalog: CatalogSite[]): string {
  for (const g of groups) {
    if (g.members.some((m) => m.id === rid)) return g.label;
  }
  return resolverLabelFromCatalog(catalog, rid);
}

function cellSummary(item: { result?: QueryResult; error?: string } | undefined): string {
  if (!item) return "—";
  if (item.error) return item.error;
  const rc = item.result?.response_code ?? "?";
  const answers = item.result?.answer ?? [];
  if (!answers.length) return `${rc} (no answers)`;
  const bits = answers.slice(0, 5).map((a) => `${String(a.type)} ${String(a.rdata ?? "").slice(0, 72)}`);
  const more = answers.length > 5 ? ` …(+${answers.length - 5})` : "";
  return `${rc}: ${bits.join("; ")}${more}`;
}

function findSiteResult(site: HubSiteResult | undefined, rid: string) {
  return site?.results?.find((x) => x.resolver_id === rid);
}

function cellSummaryForCell(site: HubSiteResult | undefined, rid: string): string {
  if (!site) return "—";
  if (site.error) return site.error;
  return cellSummary(findSiteResult(site, rid));
}

function HubResults({
  tab,
  parsed,
  selVantages,
  hubColumnResolverIds,
  hubResolverGroups,
  hubRaw,
  hubCatalog,
}: {
  tab: "matrix" | "json";
  parsed: { sites?: HubSiteResult[] };
  selVantages: string[];
  hubColumnResolverIds: string[];
  hubResolverGroups: ResolverGroup[];
  hubRaw: string;
  hubCatalog: CatalogSite[];
}) {
  if (!hubRaw) {
    return <p className="muted">Run a matrix query to compare answers across egress vantages and resolvers.</p>;
  }
  if (tab === "json") {
    try {
      return <pre className="mono block scroll">{JSON.stringify(JSON.parse(hubRaw), null, 2)}</pre>;
    } catch {
      return <pre className="mono block scroll">{hubRaw}</pre>;
    }
  }

  const siteById = new Map((parsed.sites ?? []).map((s) => [s.id, s]));
  const rowOrder = selVantages.filter((id) => siteById.has(id));
  const colOrder = hubMatrixColumnOrder(parsed, selVantages, hubColumnResolverIds);
  const summaries: string[][] = rowOrder.map((vid) =>
    colOrder.map((rid) => cellSummaryForCell(siteById.get(vid), rid)),
  );
  const flat = summaries.flat().filter((x) => x !== "—");
  const majority = majoritySummaryString(flat);
  const differsFromMajority = (cell: string) => cell !== "—" && majority !== "" && cell !== majority;
  const highlightDiff = majority !== "" && flat.some((x) => x !== majority);

  return (
    <div className="matrix-wrap scroll">
      <table className="matrix">
        <thead>
          <tr>
            <th className="corner mono">Vantage / Resolver</th>
            {colOrder.map((rid) => (
              <th key={rid} className="mono">
                <div>{matrixColumnHeaderLabel(rid, hubResolverGroups, hubCatalog)}</div>
                <div className="muted small mono">{rid}</div>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rowOrder.map((vid, ri) => (
            <tr key={vid}>
              <th className="row-head">
                <div className="mono">{vantageLabel(hubCatalog, vid)}</div>
                <div className="muted small mono">{vid}</div>
              </th>
              {colOrder.map((rid, ci) => {
                const text = summaries[ri]?.[ci] ?? "—";
                const cellDiff = highlightDiff && differsFromMajority(text);
                return (
                  <td key={rid} className={`matrix-cell mono small ${cellDiff ? "matrix-cell-diff" : ""}`} title={text}>
                    {text}
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
      {highlightDiff && (
        <p className="muted small matrix-footnote">
          Highlighted cells differ from the most common summary in this grid (useful for CDN geo checks). Open JSON for full structured data per vantage.
        </p>
      )}
    </div>
  );
}

function majoritySummaryString(values: string[]): string {
  if (!values.length) return "";
  const counts = new Map<string, number>();
  for (const v of values) counts.set(v, (counts.get(v) ?? 0) + 1);
  let best = values[0];
  let n = 0;
  for (const [s, c] of counts) {
    if (c > n) {
      best = s;
      n = c;
    }
  }
  return counts.size <= 1 ? "" : best;
}

function Results({
  tab,
  parsed,
  raw,
}: {
  tab: "table" | "json" | "dig";
  parsed: { results?: Array<{ resolver_id: string; label?: string; result?: QueryResult; error?: string }> };
  raw: string;
}) {
  const rows = parsed.results ?? [];
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set());

  useEffect(() => {
    if (rows.length === 1) setExpanded(new Set([rows[0].resolver_id]));
    else setExpanded(new Set());
  }, [raw]);

  const toggleRow = useCallback((id: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  if (!raw) {
    return <p className="muted">Run a query to see results.</p>;
  }
  if (tab === "json") {
    try {
      return <pre className="mono block scroll">{JSON.stringify(JSON.parse(raw), null, 2)}</pre>;
    } catch {
      return <pre className="mono block scroll">{raw}</pre>;
    }
  }
  const accordion = rows.length > 1;
  const isOpen = (id: string) => !accordion || expanded.has(id);

  if (tab === "dig") {
    return (
      <div className="scroll">
        {rows.map((r) => {
          const open = isOpen(r.resolver_id);
          return (
            <div key={r.resolver_id} className="dig-block resolver-section">
              {accordion ? (
                <button
                  type="button"
                  className="resolver-section-toggle"
                  onClick={() => toggleRow(r.resolver_id)}
                  aria-expanded={open}
                >
                  <span className="expand-icon mono" aria-hidden>
                    {open ? "−" : "+"}
                  </span>
                  <span className="mono small muted resolver-section-title">;; {r.label ?? r.resolver_id}</span>
                </button>
              ) : (
                <div className="mono small muted">;; {r.label ?? r.resolver_id}</div>
              )}
              {open && (
                <pre className="mono block">
                  {r.error ?? String((r.result as { dig_text?: string })?.dig_text ?? "(no dig text)")}
                </pre>
              )}
            </div>
          );
        })}
      </div>
    );
  }
  return (
    <div className="scroll">
      {rows.map((r) => {
        const open = isOpen(r.resolver_id);
        return (
          <div key={r.resolver_id} className="result-col resolver-section">
            {accordion ? (
              <button
                type="button"
                className="resolver-section-toggle"
                onClick={() => toggleRow(r.resolver_id)}
                aria-expanded={open}
              >
                <span className="expand-icon mono" aria-hidden>
                  {open ? "−" : "+"}
                </span>
                <span className="mono resolver-section-title">{r.label ?? r.resolver_id}</span>
              </button>
            ) : (
              <h3 className="mono resolver-section-static-title">{r.label ?? r.resolver_id}</h3>
            )}
            {open && (
              <>
                {r.error && <div className="banner err">{r.error}</div>}
                {r.result && <AnswerTables result={r.result} />}
              </>
            )}
          </div>
        );
      })}
    </div>
  );
}

const DNS_HEADER_FLAGS: { key: keyof MsgFlags; label: string; hint: string }[] = [
  { key: "qr", label: "QR", hint: "Response (always set on replies)" },
  { key: "aa", label: "AA", hint: "Authoritative answer" },
  { key: "tc", label: "TC", hint: "Truncated" },
  { key: "rd", label: "RD", hint: "Recursion desired" },
  { key: "ra", label: "RA", hint: "Recursion available" },
  { key: "ad", label: "AD", hint: "Authentic data (DNSSEC)" },
  { key: "cd", label: "CD", hint: "Checking disabled" },
];

const EDNS_OPTION_PRESENCE: { key: keyof EDNSOptionFlags; label: string }[] = [
  { key: "has_nsid", label: "NSID" },
  { key: "has_cookie", label: "COOKIE" },
  { key: "has_client_subnet", label: "ECS" },
  { key: "has_ede", label: "EDE" },
  { key: "has_padding", label: "PADDING" },
  { key: "has_expire", label: "EXPIRE" },
  { key: "has_tcp_keepalive", label: "TCP keepalive" },
];

function AnswerTables({ result }: { result: QueryResult }) {
  const q = result.question ?? [];
  const a = result.answer ?? [];
  const ns = result.authority ?? [];
  const ar = result.additional ?? [];
  const flags = result.flags;
  const rc = result.response_code ?? "?";
  const rcVal = result.response_code_value;
  return (
    <div>
      <QuestionTable rows={q} />
      <RRTable title="Answer" rows={a} />
      <RRTable title="Authority" rows={ns} />
      <RRTable title="Additional" rows={ar} />

      <div className="meta-block">
        <div className="rcode-line">
          <span className="rcode-label">RCODE</span>
          <span className="rcode-value mono">{rc}</span>
          {typeof rcVal === "number" && <span className="rcode-num muted small mono">({rcVal})</span>}
        </div>
        <p className="muted small" style={{ margin: "6px 0 10px" }}>
          Standard DNS header flags (read-only). QR distinguishes queries from responses.
        </p>
        <FlagCheckGrid flags={flags} defs={DNS_HEADER_FLAGS} />
      </div>

      {result.edns && <EDNSSection edns={result.edns} />}
    </div>
  );
}

function FlagCheckGrid({
  flags,
  defs,
}: {
  flags?: MsgFlags | EDNSOptionFlags;
  defs: { key: keyof MsgFlags | keyof EDNSOptionFlags; label: string; hint?: string }[];
}) {
  const f = flags as Record<string, boolean> | undefined;
  return (
    <div className="flag-grid" role="list">
      {defs.map((d) => {
        const on = Boolean(f?.[d.key as string]);
        return (
          <label key={String(d.key)} className={`flag-item ${on ? "on" : "off"}`} title={d.hint}>
            <input type="checkbox" readOnly checked={on} tabIndex={-1} />
            <span className="mono flag-abbr">{d.label}</span>
          </label>
        );
      })}
    </div>
  );
}

function EDNSSection({ edns }: { edns: EDNSReport }) {
  const of = edns.option_flags ?? {};
  const z = edns.z ?? 0;
  const ext = edns.extended_rcode_bits ?? 0;
  return (
    <div className="meta-block edns-block">
      <h4 className="section-title">EDNS (OPT)</h4>
      <div className="edns-summary mono small">
        <span>UDP payload {edns.udp_payload_size ?? "—"}</span>
        <span className="sep">·</span>
        <span>version {edns.version ?? 0}</span>
        {ext > 0 && (
          <>
            <span className="sep">·</span>
            <span title="High 8 bits of OPT TTL before folding into RCODE">ext. rcode bits {ext}</span>
          </>
        )}
        {z > 0 && (
          <>
            <span className="sep">·</span>
            <span className="warn">Z = {z} (reserved, should be 0)</span>
          </>
        )}
      </div>
      <p className="muted small" style={{ margin: "8px 0 6px" }}>
        OPT pseudo-header: DO (DNSSEC OK). Other EDNS options are listed below with wire hex when available.
      </p>
      <div className="flag-grid edns-opt-flags">
        <label className={`flag-item ${edns.do ? "on" : "off"}`} title="DNSSEC OK">
          <input type="checkbox" readOnly checked={Boolean(edns.do)} tabIndex={-1} />
          <span className="mono flag-abbr">DO</span>
        </label>
        <label className={`flag-item ${z !== 0 ? "on" : "off"}`} title="Reserved Z field non-zero">
          <input type="checkbox" readOnly checked={z !== 0} tabIndex={-1} />
          <span className="mono flag-abbr">Z≠0</span>
        </label>
      </div>
      <p className="muted small" style={{ margin: "10px 0 6px" }}>
        Option types present in this message:
      </p>
      <FlagCheckGrid flags={of} defs={EDNS_OPTION_PRESENCE} />
      {(edns.options?.length ?? 0) > 0 && (
        <>
          <h5 className="subsection-title">EDNS options (wire)</h5>
          <table className="rr edns-opt-table">
            <thead>
              <tr>
                <th>Code</th>
                <th>Name</th>
                <th>Summary</th>
                <th>Payload hex</th>
              </tr>
            </thead>
            <tbody>
              {(edns.options ?? []).map((opt, i) => (
                <tr key={i}>
                  <td className="mono">{opt.code}</td>
                  <td className="mono">{opt.code_name ?? "—"}</td>
                  <td className="mono wrap">{opt.summary || "—"}</td>
                  <td className="mono wrap hex-cell" title={opt.raw_hex || ""}>
                    {opt.raw_hex ? truncateHex(opt.raw_hex, 96) : "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </div>
  );
}

function truncateHex(s: string, max: number) {
  if (s.length <= max) return s;
  return `${s.slice(0, max)}…`;
}

/** Shared column template so Question and RR sections align (Name / TTL / Type / Class / RData). */
function DNSRRColGroup() {
  return (
    <colgroup>
      <col className="rr-col-name" />
      <col className="rr-col-ttl" />
      <col className="rr-col-type" />
      <col className="rr-col-class" />
      <col className="rr-col-rdata" />
    </colgroup>
  );
}

function QuestionTable({ rows }: { rows: QuestionRow[] }) {
  if (!rows.length) return null;
  return (
    <>
      <h4 className="section-title">Question</h4>
      <table className="rr rr-dns">
        <DNSRRColGroup />
        <thead>
          <tr>
            <th>Name</th>
            <th>TTL</th>
            <th>Type</th>
            <th>Class</th>
            <th>RData</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i}>
              <td className="mono">{row.name ?? ""}</td>
              <td className="mono muted">—</td>
              <td className="mono">{row.type ?? ""}</td>
              <td className="mono">{row.class ?? ""}</td>
              <td className="mono muted">—</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

function RRTable({ title, rows }: { title: string; rows: AnswerRow[] }) {
  if (!rows.length) return null;
  return (
    <>
      <h4 className="section-title">{title}</h4>
      <table className="rr rr-dns">
        <DNSRRColGroup />
        <thead>
          <tr>
            <th>Name</th>
            <th>TTL</th>
            <th>Type</th>
            <th>Class</th>
            <th>RData</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i}>
              <td className="mono">{String(row.name ?? "")}</td>
              <td className="mono">{String(row.ttl ?? "")}</td>
              <td className="mono">{String(row.type ?? "")}</td>
              <td className="mono">{String(row.class ?? "")}</td>
              <td className="mono wrap">{String(row.rdata ?? "")}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}
