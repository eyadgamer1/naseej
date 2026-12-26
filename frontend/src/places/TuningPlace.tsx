import { useEffect, useMemo, useState } from "react";
import { type ClothData, del, get, type Job, post, type Preview, type Scope, type Suppression } from "../api.ts";
import { Cloth } from "../cloth/Cloth.tsx";
import { useStore } from "../store.tsx";
import { day, list, plural } from "../words.ts";
import { RuleTabs } from "./RulesPlace.tsx";

type Rule = { sid: number; name: string; attack: number; benign: number; live: number };
type Tuning = { preparing?: boolean; manual: string | null; rules: Rule[]; suppressions: Suppression[]; test_set: { title: string; kind: string }[] };

export function TuningPlace({ data, recorded }: { data: ClothData; recorded?: string }) {
  const { version, jobs, start, say } = useStore();
  const [t, setT] = useState<Tuning | null>(null);
  const [error, setError] = useState("");
  const [sid, setSid] = useState<number | null>(null);
  const [kind, setKind] = useState<"all" | "by_src" | "by_dst" | "limit">("all");
  const [ip, setIp] = useState("");
  const [count, setCount] = useState("10");
  const [seconds, setSeconds] = useState("60");
  const [job, setJob] = useState<string | null>(null);
  const [done, setDone] = useState<Job | null>(null);
  const [who, setWho] = useState({ owner: "", reason: "", days: "30" });
  const [undo, setUndo] = useState<Suppression | null>(null);
  const [tick, setTick] = useState(0);
  useEffect(() => { get<Tuning>("/tuning").then((v) => { setT(v); setError(""); }, (e) => setError(e.message)); }, [version, tick]);
  const preparing = !!t?.preparing;
  useEffect(() => {
    if (!preparing) return;
    const every = setInterval(() => setTick((n) => n + 1), 3000);
    return () => clearInterval(every);
  }, [preparing]);
  useEffect(() => {
    if (!job) return;
    const j = jobs.find((x) => x.id === job);
    if (j && j.state !== "running") { setDone(j); setJob(null); }
  }, [jobs, job]);

  useEffect(() => { if (recorded) get<Job>(`/jobs/${recorded}`).then(setDone, (e) => setError(e.message)); }, [recorded]);
  const p: Preview | null = done?.state === "done" ? done.result : null;
  const loosen = useMemo(() => new Set((p?.cells ?? []).map((c) => `${c.host}/${c.technique}`)), [p]);
  const recent = useRecent(data);
  const chosen = t?.rules.find((r) => r.sid === sid);
  const reset = () => { setDone(null); setJob(null); };
  const scope = (): Scope => ({
    sid: sid!, ...(kind === "limit" ? { track: "by_src", count: Number(count), seconds: Number(seconds) } : kind === "all" ? {} : { track: kind, ip: ip.trim() }),
  });
  const preview = async (s: Scope) => { reset(); const j = await start("/preview", s); if (j) setJob(j.id); };
  const narrower = () => {
    const s = p!.narrower!.scope;
    setKind(s.track as "by_src"); setIp(s.ip!); preview(s);
  };
  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const s = await post<Suppression & { manual: string | null }>("/suppressions", { preview: p!.id, owner: who.owner, reason: who.reason, days: Number(who.days) });
      setUndo(s); reset(); setSid(null);
      say(s.manual ?? "Saved. Some checks lose protection where this rule was the proof.");
    } catch (e) { say((e as Error).message, true); }
  };
  const end = async (s: Suppression) => {
    try { const r = await del<{ manual: string | null }>(`/suppressions/${s.id}`); setUndo(null); say(r.manual ?? "Undone. Run the tests again to get the protection back."); } catch (e) { say((e as Error).message, true); }
  };

  if (error) return <main id="main"><RuleTabs at="tuning" /><p role="alert">{error}</p></main>;
  if (!t) return <main id="main"><RuleTabs at="tuning" /><p>Reading the rules.</p></main>;
  const active = (t.suppressions ?? []).filter((s) => s.active);
  return (
    <main id="main" className="tuning-place">
      <RuleTabs at="tuning" />
      <section className="edit">
        <p className="intro">Mute a noisy rule safely: see first which attacks you would miss.</p>
        <h1>Mute a rule</h1>
        {data.replay && <p>This is a replay, so nothing can be changed here.{p && ` The recorded preview was to ${p.words}.`}</p>}
        <div role="status">{preparing && <p>Preparing: replaying the test set with the current rules. This takes about a minute.</p>}</div>
        {preparing && <progress aria-label="Preparing the rules" />}
        {!data.replay && <>
        <label htmlFor="rule">Rule</label>
        <select id="rule" disabled={preparing} value={sid ?? ""} onChange={(e) => { setSid(Number(e.target.value) || null); reset(); }}>
          <option value="">Choose a rule</option>
          {t.rules.map((r) => <option key={r.sid} value={r.sid}>{r.name} ({r.sid})</option>)}
        </select>
        {chosen && <>
          <p className="quiet">In our test set it fires in {plural(chosen.attack, "alert")} on attacks and {chosen.benign} on harmless traffic. {chosen.live ? `It fired ${plural(chosen.live, "time")} here in the last 24 hours.` : "It has not fired here in the last 24 hours."}</p>
          <fieldset><legend>Mute it</legend>
            {([["all", "everywhere"], ["by_src", "for traffic from one address"], ["by_dst", "for traffic to one address"], ["limit", "until it repeats often enough"]] as const).map(([v, text]) =>
              <label key={v}><input type="radio" name="kind" checked={kind === v} onChange={() => { setKind(v); reset(); }} />{text}</label>)}
          </fieldset>
          {(kind === "by_src" || kind === "by_dst") && <div><label htmlFor="ip">Address or network</label><input id="ip" value={ip} placeholder="10.77.0.5" onChange={(e) => { setIp(e.target.value); reset(); }} /></div>}
          {kind === "limit" && <div className="pair"><div><label htmlFor="count">Alerts needed</label><input id="count" type="number" min="1" value={count} onChange={(e) => { setCount(e.target.value); reset(); }} /></div>
            <div><label htmlFor="secs">Within seconds</label><input id="secs" type="number" min="1" value={seconds} onChange={(e) => { setSeconds(e.target.value); reset(); }} /></div></div>}
          {!p && <button className="act" disabled={!!job || ((kind === "by_src" || kind === "by_dst") && !ip.trim())} onClick={() => preview(scope())}>{job ? "Replaying the test set" : "Show what I would miss"}</button>}
          {done?.state === "failed" && <p role="alert">The check failed: {done.error}</p>}
        </>}
        </>}
        {p && <div className="verdict" role="status">
          <h2>{p.hides.length ? `This removes ${plural(p.benign_removed, "false alert")} and hides an attack` : p.loses.length ? `This removes ${plural(p.benign_removed, "false alert")}, and this rule would no longer report an attack` : p.benign_removed ? `This removes ${plural(p.benign_removed, "false alert")} and loses no attack` : "This changes nothing useful"}</h2>
          {!p.fires_in_test_set && <p>The rule never fires in our test set, so we cannot say what it would hide.</p>}
          {p.loses.map((l) => <p key={l.scenario} className={l.still_caught_by.length ? "" : "loss"}>{l.still_caught_by.length
            ? <>This rule would no longer report <strong>{l.title.toLowerCase()}</strong> from {l.source_ip}. Another rule still catches it: {l.still_caught_by[0]}{l.still_caught_by.length > 1 && ` and ${l.still_caught_by.length - 1} more`}.</>
            : <>It would hide <strong>{l.title.toLowerCase()}</strong> from {l.source_ip} completely. Nothing else catches it.</>}</p>)}
          {p.narrower && <div className="narrower"><p>A safer version loses no attack in the test set: <strong>{p.narrower.words}</strong>. It removes {plural(p.narrower.benign_removed, "false alert")}.</p>{!data.replay && <button className="act" onClick={narrower}>Use this version</button>}</div>}
          {p.cells.length > 0 && <p>{plural(p.cells.length, "check")} would lose protection. The cloth shows where.</p>}
          <p className="quiet">This covers only the {p.attacks} attacks and {p.benign} kinds of harmless traffic in our test set. Other attacks may be hidden too.</p>
          <details className="more"><summary>Show details</summary>
            {Object.entries(p.benign_by_scenario).map(([k, n]) => <p key={k}>Gone from “{k}”: {plural(n, "alert")}.</p>)}
            <pre tabIndex={0}>{p.line}</pre>
          </details>
          {!data.replay && <form onSubmit={save}>
            <label htmlFor="owner">Who owns this change</label><input id="owner" required maxLength={80} value={who.owner} onChange={(e) => setWho({ ...who, owner: e.target.value })} />
            <label htmlFor="reason">Why it is safe</label><input id="reason" required minLength={3} maxLength={300} value={who.reason} onChange={(e) => setWho({ ...who, reason: e.target.value })} />
            <label htmlFor="days">Ends after days</label><input id="days" type="number" required min="1" max="365" value={who.days} onChange={(e) => setWho({ ...who, days: e.target.value })} />
            <div className="row"><button className="act">{p.hides.length ? "Save, and accept the blind spot" : "Save"}</button><button type="button" className="plain" onClick={reset}>Cancel</button></div>
          </form>}
        </div>}
        {undo && <p className="undo">Saved: {undo.words}. <button className="link" onClick={() => end(undo)}>Undo</button></p>}
        <h2>Muted now</h2>
        {active.length ? <ul className="silenced">{active.map((s) => <li key={s.id}><strong>{s.rule ?? s.line}</strong><p>{s.words[0].toUpperCase() + s.words.slice(1)}. {s.owner}: {s.reason}. Ends {day(s.expires)}.</p>
          {s.retest && <p className={s.retest.worse.length || s.retest.error ? "loss" : "quiet"}>{s.retest.error ?? (s.retest.worse.length ? `The rules changed. Together with the other active changes, this now also hides ${list(s.retest.worse)}.` : "Tested again after the last rule change. It hides nothing new.")}</p>}
          {!data.replay && <button className="plain" onClick={() => end(s)}>End it now</button>}</li>)}</ul> : <p>Naseej has no muted rule.</p>}
        {t.manual && <p className="loss">{t.manual} Naseej cannot see whether this was done.</p>}
      </section>
      {!p && !preparing && <RuleActivity rules={t.rules} />}
      {p && <section className="swatchcloth" aria-label="What the change does to the cloth"><div><Cloth data={recent} rowH={12} loosen={loosen} compact /></div>
        <p className="quiet">{p ? `The loose places are what this change would cost.${data?.replay ? "" : " Cancel weaves them back."}` : "The newest three hours. Check a change to see where the cloth would loosen."}</p></section>}
    </main>);
}

function useRecent(data: ClothData): ClothData {
  return useMemo(() => ({
    ...data, times: data.times.slice(0, 36),
    hosts: data.hosts.map((h) => ({ ...h, volume: h.volume.slice(0, 36), states: Object.fromEntries(Object.entries(h.states).map(([k, v]) => [k, v.slice(0, 36)])) })),
  }), [data]);
}

function RuleActivity({ rules }: { rules: Rule[] }) {
  const [q, setQ] = useState("");
  const filtered = rules.filter((r) => (r.name + " " + r.sid).toLowerCase().includes(q.trim().toLowerCase()));
  return <section className="glass rule-activity">
    <h2>Rule activity</h2>
    <p className="quiet">Compare alerts from attack scenarios and normal traffic in the test set.</p>
    <input type="search" aria-label="Search rules" placeholder="Search by rule name or ID" value={q} onChange={(e) => setQ(e.target.value)} />
    {filtered.length ? <table><thead><tr>
      <th scope="col">Rule</th><th scope="col">Attack</th><th scope="col">Normal</th>
    </tr></thead>
      <tbody>{filtered.map((r) => <tr key={r.sid}>
        <th scope="row">{r.name}<code>{r.sid}</code></th>
        <td>{r.attack}</td><td>{r.benign}</td>
      </tr>)}</tbody>
    </table> : <p>No matching rules.</p>}
  </section>;
}
