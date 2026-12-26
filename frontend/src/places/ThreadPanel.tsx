import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import { type Evidence, type Fray, get, type NEvent, type Thread } from "../api.ts";
import { useStore } from "../store.tsx";
import { about, clock, list, plural } from "../words.ts";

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

export function ThreadPanel({ id, onClose }: { id: string; onClose?: () => void }) {
  const { version, start, jobs, data, now, say } = useStore();
  const [t, setT] = useState<Thread | null | undefined>();
  const [events, setEvents] = useState<NEvent[]>([]);
  const [open, setOpen] = useState<string[]>([]);
  const [error, setError] = useState("");
  const top = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    get<Thread[]>(`/threads?hours=24${now ? `&now=${now}` : ""}`).then((all) => { setT(all.find((x) => x.id === id) ?? null); setError(""); }, (e) => setError(e.message));
  }, [id, version, now]);
  const ids = t ? [...t.alerts.slice(0, 150), ...t.records.slice(0, 200)].join("&id=") : "";
  useEffect(() => { if (ids) get<NEvent[]>(`/events?id=${ids}`).then(setEvents, (e) => setError(e.message)); }, [ids]);
  useEffect(() => { if (onClose && t && !document.activeElement?.closest(".guide")) top.current?.focus({ preventScroll: true }); }, [!!t]);
  const line = useMemo(() => beads(events), [events]);

  if (error) return <div className="thread"><p role="alert">{error}</p></div>;
  if (t === null) return <div className="thread"><p>This alert group is no longer in the last 24 hours.</p>{onClose && <button className="plain" onClick={onClose}>Back to the cloth</button>}</div>;
  if (!t) return <div className="thread"><p>Reading the records.</p></div>;

  // Test the alert a person would care about: the most severe one, and our own detections before the rest.
  const best = events.filter((e) => e.kind === "alert").sort((a, b) => a.severity - b.severity || Number((b.sid ?? 0) >= 9e6) - Number((a.sid ?? 0) >= 9e6))[0];
  const mine = events.filter((e) => e.kind === "alert" && ((e.sid ?? 0) >= 9e6 || e.name.startsWith("Naseej::") || e.name.startsWith("SSH::")));
  const choices = [...new Map((mine.length ? mine : best ? [best] : []).map((e) => [e.name, e])).values()];
  const running = jobs.some((j) => j.state === "running" && j.kind === "fray");
  const show = (ev: string[]) => setOpen(ev);

  return (
    <article className="thread">
      <header>
        <h2 tabIndex={-1} ref={top}>{about(t)}</h2>
        <p className="quiet">{t.title}</p>
        <p>From {t.actor_name}{t.actor && t.actor_name !== t.actor && ` (${t.actor})`} to {t.target_names.length ? list(t.target_names.slice(0, 4)) : "an unnamed target"}, {clock(t.start, true)}{t.end - t.start > 1 && ` to ${clock(t.end, true)}`}. {t.source === "security-onion" ? "Seen by Security Onion." : "Seen by the dev pipeline, not by Security Onion."}</p>
        {onClose && <button className="plain" onClick={onClose}>Close <kbd>Esc</kbd></button>}
      </header>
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
      <details className="more">
        <summary>Show details</summary>
        <h3>What happened, in order</h3>
        <ol className="line" aria-label="What happened, in order">
          {line.map((b) => (
            <li key={b.label + b.alert} className={(b.alert ? "is-alert " : "") + b.engine}>
              <time>{clock(b.events[0].ts, true)}</time>
              <button className="link" onClick={() => show(b.events.map((e) => e.id))}>{b.label}</button>
              <span className="quiet">{b.engine === "zeek" ? "Zeek" : "Suricata"}{b.events.length > 1 && `, ${b.events.length} times`}</span>
            </li>))}
        </ol>
        {t.missing.length > 0 && <section className="missing"><h3>What we do not know</h3><ul>{t.missing.map((m) => <li key={m.text}>{m.text}</li>)}</ul></section>}
      </details>
      {open.length > 0 && <Raw ids={open} onClose={() => setOpen([])} />}
    </article>
  );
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
