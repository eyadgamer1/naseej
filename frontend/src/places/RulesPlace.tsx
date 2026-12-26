import { useEffect, useRef, useState } from "react";
import { type ClothData, get, type RuleRow } from "../api.ts";
import { RuleText } from "../RuleText.tsx";
import { useStore } from "../store.tsx";
import { ago, plural } from "../words.ts";
import { WhyButton } from "../WhyPanel.tsx";
import "../rules.css";

const NONE = "Not in the record";
const SEVERITY: Record<number, string> = { 1: "High", 2: "Medium", 3: "Low" };
const ENGINE = { suricata: "Suricata", zeek: "Zeek" };

export function RuleTabs({ at }: { at: "rules" | "tuning" }) {
  return <nav className="rule-tabs" aria-label="Rules and tuning">
    <a href="#/rules" aria-current={at === "rules" ? "page" : undefined}>Rules</a>
    <a href="#/tuning" aria-current={at === "tuning" ? "page" : undefined}>Tuning</a>
  </nav>;
}

export function RulesPlace({ path, go }: { path: string[]; go: (h: string) => void }) {
  const { data, version, now } = useStore();
  const [rules, setRules] = useState<RuleRow[] | null>(null);
  const [error, setError] = useState("");
  const [q, setQ] = useState("");
  const [engine, setEngine] = useState("");
  const key = path[2];
  const open = useRef<HTMLLIElement>(null);
  useEffect(() => { get<RuleRow[]>(`/rules${now ? `?now=${now}` : ""}`).then((r) => { setRules(r); setError(""); }, (e) => setError(e.message)); }, [version, now]);
  useEffect(() => { open.current?.scrollIntoView({ block: "start" }); }, [key, !!rules]);

  const words = q.trim().toLowerCase();
  const shown = (rules ?? []).filter((r) => r.key === key || ((!engine || r.engine === engine) &&
    `${r.name} ${r.sid ?? ""} ${r.technique?.id ?? ""} ${r.technique?.name ?? ""}`.toLowerCase().includes(words)));
  const section = (title: string, list: RuleRow[]) => <section aria-label={title}>
    <h2>{title}</h2>
    {list.length ? <ul className="rule-list">{list.map((r) => <li key={r.key} ref={r.key === key ? open : undefined} className="glass rule-card">
      <Rule r={r} open={r.key === key} data={data!} go={go} />
    </li>)}</ul> : <p className="quiet">{words || engine ? "No matching rules." : "No rules here."}</p>}
  </section>;

  return (
    <main id="main" className="rules-place">
      <RuleTabs at="rules" />
      <div>
        <p className="intro">A rule tells a sensor what to look for. Naseej reads the rules and never changes them.</p>
        <h1>Detection rules</h1>
        {data?.replay && <p className="quiet">This is recorded evidence. The counts and times come from the recording.</p>}
      </div>
      <aside className="glass rule-difference" aria-label="Four things that are easy to mix up">
        <dl>
          <div><dt>Detection rule</dt><dd>Lives in the sensor. It decides what raises an alert.</dd></div>
          <div><dt>Tuning</dt><dd>Mutes a rule in Security Onion.</dd></div>
          <div><dt>Dashboard filter</dt><dd>Only hides things on this screen.</dd></div>
          <div><dt>Correlation</dt><dd>Naseej groups alerts that belong together.</dd></div>
        </dl>
      </aside>
      <div className="rule-filters">
        <label>Search detection rules<input type="search" placeholder="Name, SID or technique" value={q} onChange={(e) => setQ(e.target.value)} /></label>
        <label>Sensor<select value={engine} onChange={(e) => setEngine(e.target.value)}>
          <option value="">All sensors</option><option value="suricata">Suricata</option><option value="zeek">Zeek</option></select></label>
      </div>
      {error && <p role="alert">{error}</p>}
      {!rules ? !error && <p role="status">Reading the rules.</p> : <>
        {key && !rules.some((r) => r.key === key) && <p role="status">The rule you asked for is not in this list.</p>}
        {section("Our lab rules", shown.filter((r) => r.ours))}
        {section("Other rules that fired in the last 24 hours", shown.filter((r) => !r.ours))}
      </>}
    </main>);
}

function Rule({ r, open, data, go }: { r: RuleRow; open: boolean; data: ClothData; go: (h: string) => void }) {
  const hosts = data.cells.filter((c) => c.technique === r.technique?.id).map((c) => c.host);
  const host = hosts.includes("web-01") ? "web-01" : hosts[0];
  const facts: [string, string | number | null][] = [
    ["Sensor", ENGINE[r.engine]], ["SID", r.sid], ["Revision", r.rev], ["Severity", r.severity == null ? null : SEVERITY[r.severity] ?? String(r.severity)],
    ["Technique", r.technique && `${r.technique.id} ${r.technique.name}`], ["Alerts in 24 hours", plural(r.count_24h, "alert")],
    ["Last seen", r.last_seen == null ? null : ago(data.now - r.last_seen)],
  ];
  return <>
    <h3><button className="link" aria-expanded={open} onClick={() => go(open ? "/rules" : `/rules/${encodeURIComponent(r.key)}`)}>{r.name}</button></h3>
    <p>{r.plain}</p>
    <dl className="rule-facts">{facts.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v ?? NONE}</dd></div>)}</dl>
    {r.count_24h === 0 && <div className="rule-silent">
      <p>No alert in the last 24 hours. That does not prove that it works.</p>
      {host && <button className="plain" onClick={() => go(`/validate/${encodeURIComponent(host)}/${r.technique!.id}`)}>Validate it on {host}</button>}
    </div>}
    {open && <div className="rule-open">
      <dl className="rule-facts">
        <div><dt>Origin</dt><dd>{r.origin ?? NONE}</dd></div>
        <div><dt>Ruleset</dt><dd>{r.ruleset ?? NONE}</dd></div>
        <div><dt>Enabled</dt><dd>{r.enabled == null ? NONE : r.enabled ? "Yes" : "No"}</dd></div>
      </dl>
      <h4>The original rule</h4>
      {r.text ? <RuleText text={r.text} /> : <p>{r.why_no_text ?? NONE}</p>}
      {r.last_alert && <WhyButton id={r.last_alert} label="See the newest alert" />}
    </div>}
  </>;
}
