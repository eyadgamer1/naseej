import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import { type Evidence, type Fray, get, type NEvent, type Thread } from "../api.ts";
import { useStore } from "../store.tsx";
import { about, ATTACK, clock, day, falseAlarm, list, nextSteps, plural, severityWord, span, techniques } from "../words.ts";
import { WhyButton } from "../WhyPanel.tsx";
import "../alerts.css";

/** The newest answer, shared by the list and the panel, so that switching groups shows content at once. */
let latest: { key: string; at: number; all: Thread[] } | null = null;
let asked: { key: string; at: number; answer: Promise<Thread[]> } | null = null;
const EVERY = 5000; // the server needs more than a second for this, and `version` changes several times a minute

/** The alert groups of the last 24 hours, reloaded at most every 5 seconds. Old content stays while loading. */
export function useThreads(want?: string): [Thread[] | null, string] {
  const { version, now, mode } = useStore();
  const key = `${mode}|${now ?? ""}`;
  const [, redraw] = useState(0);
  const [error, setError] = useState("");
  const forced = useRef("");
  useEffect(() => {
    const have = latest?.key === key ? latest : null;
    // A group that the old answer does not know yet is asked for at once, one time.
    const missing = !!want && forced.current !== want && !have?.all.some((t) => t.id === want);
    const load = () => {
      if (missing || asked?.key !== key || Date.now() - asked.at >= EVERY) asked = { key, at: Date.now(), answer: get<Thread[]>(`/threads?hours=24${now ? `&now=${now}` : ""}`) };
      const mine = asked;
      mine.answer.then((all) => {
        if (latest?.key !== key || latest.at <= mine.at) latest = { key, at: mine.at, all };
        if (want) forced.current = want;
        setError(""); redraw((n) => n + 1); // harmless after unmount
      }, (e) => { if (asked === mine) asked = null; setError(e.message); });
    };
    const timer = setTimeout(load, !have || missing || asked?.key !== key ? 0 : Math.max(0, asked.at + EVERY - Date.now()));
    return () => clearTimeout(timer);
  }, [key, version, want]);
  const all = latest?.key === key ? latest.all : null;
  // Not found in an old answer is not yet "gone".
  return [want && forced.current !== want && !all?.some((t) => t.id === want) ? null : all, error];
}

/** Keyed by id, so that nothing of one group is ever shown under another. */
export const ThreadPanel = (p: { id: string; onClose?: () => void }) => <Panel key={p.id} {...p} />;

type Bead = { events: NEvent[]; label: string; alert: boolean; engine: string };

/** One readable line per kind of event, so 57 equal alerts are one bead and not 57. */
function beads(events: NEvent[]): Bead[] {
  const out: Bead[] = [], ports = new Map<string, Set<number | null>>();
  for (const e of events) if (e.dataset === "conn") ports.set(e.dst, (ports.get(e.dst) ?? new Set()).add(e.dport));
  for (const e of [...events].sort((a, b) => a.ts - b.ts)) {
    const tried = e.dataset === "conn" ? ports.get(e.dst)!.size : 0; // a scan is one bead, not a thousand
    const label = e.kind === "alert" ? e.name : tried > 6 ? `Connections to ${tried} ports on ${e.dst}` : describe(e);
    const same = out.find((b) => b.label === label && b.alert === (e.kind === "alert"));
    if (same) same.events.push(e);
    else out.push({ events: [e], label, alert: e.kind === "alert", engine: e.engine });
  }
  return out;
}
function describe(e: NEvent): string {
  const r = e.raw as Record<string, any>;
  switch (e.dataset) {
    case "conn": return `Connection to ${e.dst} port ${e.dport}`;
    case "ssh": return r.auth_success ? "SSH login succeeded" : "SSH login did not succeed";
    case "dns": return "DNS lookups";
    case "http": return `Web requests to ${e.dst}`;
    case "smb_mapping": return "Opened a file share";
    case "smb_files": return "Touched a file on a share";
    case "ftp": return "FTP command";
    case "files": return "File seen on the wire";
    default: return e.dataset;
  }
}

function Panel({ id, onClose }: { id: string; onClose?: () => void }) {
  const { version, start, jobs, data, say } = useStore();
  const [all, threadsError] = useThreads(id);
  const t = all ? all.find((x) => x.id === id) ?? null : undefined;
  const [events, setEvents] = useState<NEvent[]>([]);
  const [open, setOpen] = useState<string[]>([]);
  const [eventsError, setError] = useState("");
  const error = threadsError || eventsError;
  const top = useRef<HTMLHeadingElement>(null);

  const ids = t ? [...t.alerts.slice(0, 150), ...t.records.slice(0, 200)].join("&id=") : "";
  useEffect(() => {
    let alive = true;
    if (ids) get<NEvent[]>(`/events?id=${ids}`).then((v) => { if (alive) { setEvents(v); setError(""); } }, (e) => { if (alive) setError(e.message); });
    return () => { alive = false; };
  }, [ids]);
  useEffect(() => { if (onClose && t && !document.activeElement?.closest(".guide")) top.current?.focus({ preventScroll: true }); }, [!!t]);
  const line = useMemo(() => beads(events), [events]);

  if (t === null) return <div className="thread"><p>This alert group is no longer in the last 24 hours.</p>{onClose && <button className="plain" onClick={onClose}>Back to the cloth</button>}</div>;
  if (!t) return <div className="thread">{error ? <p role="alert">{error}</p> : <p>Reading the records.</p>}</div>;

  // The alert a person would care about comes first: the most severe one, and our own detections before the rest.
  const alerts = events.filter((e) => e.kind === "alert").sort((a, b) => a.severity - b.severity || Number((b.sid ?? 0) >= 9e6) - Number((a.sid ?? 0) >= 9e6));
  const best = alerts[0];
  const mine = alerts.filter((e) => (e.sid ?? 0) >= 9e6 || e.name.startsWith("Naseej::") || e.name.startsWith("SSH::"));
  const choices = [...new Map((mine.length ? mine : best ? [best] : []).map((e) => [e.name, e])).values()];
  const rules = [...new Map([...alerts].reverse().map((e) => [`${e.name} ${e.sid}`, e])).values()].reverse();
  const running = jobs.some((j) => j.state === "running" && j.kind === "fray");
  const show = (ev: string[]) => setOpen(ev);
  const found = techniques(t.marks);
  const alarm = falseAlarm(t);
  const sensor = (e: string) => (e === "zeek" ? "Zeek" : "Suricata");
  const sensors = [...new Set(alerts.map((e) => sensor(e.engine)))];
  const unread = <p className="quiet">Loading the alerts.</p>;
  const ruleRows = (part: NEvent[]) => <ul className="al-rules">{part.map((e) => (
    <li key={`${e.name} ${e.sid}`}>
      <span><strong>{e.name}</strong> <span className="quiet">{e.sid ? `SID ${e.sid}` : "No SID in the record"}, {severityWord(e.severity)}</span></span>
      <WhyButton id={e.id} label="Explain this rule" />
    </li>))}</ul>;

  return (
    <article className="thread">
      <header>
        <h2 tabIndex={-1} ref={top}>{about(t)}</h2>
        {found.length > 1 && <Chips found={found} />}
        <p className="quiet">{t.title}</p>
        <p className="al-source">{data?.replay ? "Recorded evidence. Not happening now." : "Live record."} {t.source === "security-onion" ? "Seen by Security Onion." : "Seen by the dev pipeline, not by Security Onion."}</p>
        {onClose && <button className="plain" onClick={onClose}>Close <kbd>Esc</kbd></button>}
      </header>
      {error && <p role="alert">{error}</p>}
      <section className="al-q"><h3>What happened?</h3>
        <p>{found.length ? `${list(found.map((k) => ATTACK[k].name))}: ` : ""}{plural(t.alerts.length, "alert")}. The most severe is {severityWord(t.severity)}.{t.canary && " This was our own test."}</p>
      </section>
      <section className="al-q"><h3>When?</h3>
        <p>{day(t.start)}, {clock(t.start, true)}{t.end - t.start > 1 ? ` to ${clock(t.end, true)} (${span(t.end - t.start)})` : ""}.</p>
      </section>
      <section className="al-q"><h3>Which devices?</h3>
        <p>From {t.actor_name || "Not in the record"}{t.actor && t.actor_name !== t.actor && ` (${t.actor})`} to {t.targets.length
          ? list(t.targets.slice(0, 4).map((ip, i) => (t.target_names[i] && t.target_names[i] !== ip ? `${t.target_names[i]} (${ip})` : ip))) : "Not in the record"}{t.targets.length > 4 && ` and ${t.targets.length - 4} more`}.</p>
      </section>
      <section className="al-q"><h3>Which sensor saw it?</h3>
        {events.length ? <p>{sensors.length ? `${list(sensors)} raised the alerts.` : "Not in the record."}</p> : unread}
      </section>
      <section className="al-q"><h3>Which rule triggered?</h3>
        {!events.length ? unread : !rules.length ? <p>Not in the record.</p> : ruleRows(rules.slice(0, 5))}
        {rules.length > 5 && <details className="more"><summary>Show details</summary>{ruleRows(rules.slice(5))}</details>}
        {t.alerts.length > 150 && <p className="quiet">Only the first 150 of {t.alerts.length} alerts were checked for rules.</p>}
      </section>
      <section className="al-q"><h3>Why did it trigger?</h3>
        {best ? <>
          <p>{sensor(best.engine)} saw traffic that matches the rule "{best.name}".{found[0] && ` This kind of rule looks for this: ${ATTACK[found[0]].means}`}</p>
          <WhyButton id={best.id} />
        </> : events.length ? <p>Not in the record.</p> : unread}
      </section>
      <section className="al-q"><h3>Could it be a false positive?</h3>
        <p><strong>{alarm.word}.</strong> {alarm.text}</p>
      </section>
      <section className="al-q"><h3>What next?</h3>
        {t.canary && <p>This was our own test, so there is nothing to do. For a real attack of this kind:</p>}
        <ol className="al-steps">{nextSteps(found[0]).map((s) => <li key={s}>{s}</li>)}</ol>
      </section>
      <section className="al-q"><h3>What happened, in order</h3>
        {!events.length && unread}
        <ol className="line al-line" aria-label="What happened, in order">
          {line.map((b) => (
            <li key={b.label + b.alert} className={(b.alert ? "is-alert " : "") + b.engine}>
              <time>{clock(b.events[0].ts, true)}</time>
              <span><button className="link" onClick={() => show(b.events.map((e) => e.id))}>{b.label}</button>
                <span className="quiet">{b.alert && "Alert. "}{sensor(b.engine)}{b.events.length > 1 && `, ${b.events.length} times`}</span></span>
            </li>))}
        </ol>
      </section>
      <div className="sides">
        <Side title="Points to an attack" rows={t.for} none="Nothing here points to an attack." onShow={show} />
        <Side title="Points to something harmless" rows={t.against} none="Nothing here points to a harmless cause." onShow={show} />
      </div>
      <section className="fraying">
        <h3>Would a changed attack still be noticed?</h3>
        <p>We repeat the attack with small changes and check if the alert still arrives.</p>
        {choices.map((e) => (
          <FrayBlock key={e.name} alert={e} version={version} running={running} replay={!!data?.replay}
            onStart={async () => { if (await start("/fray", { alert: e.id })) say("Trying variations of the attack."); }} />))}
      </section>
      {t.missing.length > 0 && <section className="missing"><h3>What we do not know</h3><ul>{t.missing.map((m) => <li key={m.text}>{m.text}</li>)}</ul></section>}
      {events.length > 0 && <details className="more al-raw">
        <summary>Show details</summary>
        <button className="link" onClick={() => show(events.map((e) => e.id))}>Open the raw records</button>
      </details>}
      {open.length > 0 && <Raw ids={open} onClose={() => setOpen([])} />}
    </article>
  );
}

export function Chips({ found }: { found: string[] }) {
  return <span className="al-chips">{found.map((k) => <span key={k}>{ATTACK[k].name}</span>)}</span>;
}

function Side({ title, rows, none, onShow }: { title: string; rows: Evidence[]; none: string; onShow: (ids: string[]) => void }) {
  const items = (part: Evidence[]) => <ul>{part.map((r) => <li key={r.text}>{r.events.length ? <button className="link" onClick={() => onShow(r.events)}>{r.text}</button> : r.text}</li>)}</ul>;
  return (
    <section><h3>{title}</h3>
      {rows.length ? items(rows.slice(0, 4)) : <p className="quiet">{none}</p>}
      {rows.length > 4 && <details className="more"><summary>Show details</summary>{items(rows.slice(4))}</details>}
    </section>);
}

function FrayBlock({ alert, version, running, onStart, replay }: { alert: NEvent; version: number; running: boolean; onStart: () => void; replay: boolean }) {
  const [f, setF] = useState<Fray | null>(null);
  useEffect(() => { get<Fray | null>(`/fray/${alert.id}`).then(setF, () => setF(null)); }, [alert.id, version]);
  if (!f) return (
    <div className="fray"><p>{alert.name}</p>
      {replay ? <p className="quiet">No variations were recorded for this alert.</p>
        : <button className="act" disabled={running} onClick={onStart}>{running ? "Trying variations now" : "Try variations of this attack"}</button>}</div>);
  const ran = f.variations.filter((v) => v.applies), skipped = f.variations.filter((v) => !v.applies);
  return (
    <div className="fray">
      <p>{f.signature}</p>
      {f.parity === "differs"
        ? <p role="status"><strong>Shadow engine differs.</strong> It does not give the same alerts as Security Onion for this traffic, so a score would mean nothing.</p>
        : <>
          <p className="held">Held {f.held} of {f.total}</p>
          <p className="quiet">{f.parity === "same" ? "The shadow engine gives the same alerts as Security Onion for this traffic." : "Not compared with Security Onion for this traffic."}</p>
          {(ran.length > 0 || skipped.length > 0 || f.drafts.length > 0) && <details className="more"><summary>Show details</summary>
          <ul className="variations">{ran.map((v) => (
            <li key={v.id} className={v.held ? "ok" : v.others?.length ? "other" : "gone"}>
              <strong>{v.title}</strong> <span>{v.held ? "Still caught." : v.others?.length ? `This rule missed it. ${v.others[0]} still caught it.` : "Nothing caught it."}</span>
            </li>))}</ul>
          {skipped.length > 0 && <details><summary>{plural(skipped.length, "variation")} did not apply and {skipped.length === 1 ? "is" : "are"} not counted</summary>
            <dl>{skipped.map((v) => <Fragment key={v.id}><dt>{v.title}</dt><dd>{v.reason}</dd></Fragment>)}</dl></details>}
          {f.drafts.map((d) => <div key={d.variation} className="draft">
            <h4>A draft rule for this gap</h4><p>{d.idea} {d.closes_gap ? "It catches the variation" : "It does not catch the variation"}{d.fires_on_original ? " and the original attack" : ""}. {Object.keys(d.false_alerts).length ? `It also fires on harmless traffic: ${list(Object.keys(d.false_alerts))}. Do not use it as it is.` : "It stayed quiet on all our benign traffic."}</p>
            <pre tabIndex={0}>{d.rule}</pre><p className="quiet">Naseej never deploys rules. Add it in Security Onion yourself if you want it.</p></div>)}
          </details>}
        </>}
    </div>);
}

function Raw({ ids, onClose }: { ids: string[]; onClose: () => void }) {
  const box = useRef<HTMLDialogElement>(null);
  const [rows, setRows] = useState<NEvent[]>([]);
  useEffect(() => { get<NEvent[]>(`/events?id=${ids.slice(0, 40).join("&id=")}`).then(setRows); box.current?.showModal(); }, [ids]);
  return (
    <dialog ref={box} onClose={onClose} aria-label="Raw records" className="raw">
      <form method="dialog"><h3>{ids.length > 40 ? `First 40 of ${ids.length} raw records` : plural(ids.length, "raw record")}</h3><button className="plain">Close</button></form>
      <div tabIndex={0} role="region" aria-label="Records">{rows.map((r) => <details key={r.id} open={rows.length === 1}><summary>{clock(r.ts, true)} {r.name} <span className="quiet">{r.source}</span></summary><pre>{JSON.stringify(r.raw, null, 2)}</pre></details>)}</div>
    </dialog>);
}
