import { Check, Copy, Minus, SearchCheck, X } from "lucide-react";
import { Fragment, useEffect, useRef, useState } from "react";
import { type ApiError, type Explain, get, type NEvent } from "./api.ts";
import { segments } from "./marks.ts";
import { RuleText } from "./RuleText.tsx";
import { useStore } from "./store.tsx";
import { ATTACK, clock, day, inText } from "./words.ts";
import "./why.css";

const NONE = "Not in the record";
const SEVERITY: Record<number, string> = { 1: "High", 2: "Medium", 3: "Low" };
const ENGINE = { suricata: "Suricata", zeek: "Zeek" };
const LIKELY = { yes: "Yes, a false alarm is likely.", possible: "It is possible.", unlikely: "It is unlikely." };
const FILTERS = [
  ["rule", "Part of the rule", "Conditions written inside the rule. The sensor checks them before it raises an alert."],
  ["tuning", "Tuning in Security Onion or Naseej", "Changes a person made to limit or silence this rule."],
  ["dashboard", "Dashboard filters", "What this screen shows or hides. They do not change what the sensor detects."],
  ["correlation", "Correlation", "How this alert is grouped with other records."],
] as const;
const SECTIONS = [
  ["happened", "What happened"], ["fired", "Why the rule fired"], ["proof", "The proof"], ["rule", "The rule"],
  ["false", "False positive?"], ["filters", "Filters and grouping"], ["technical", "Technical evidence"],
] as const;

export function WhyButton({ id, label = "Why was this detected?" }: { id: string; label?: string }) {
  const { openWhy } = useStore();
  return <button type="button" className="plain" onClick={() => openWhy(id)}><SearchCheck />{label}</button>;
}

export function WhyPanel({ id, onClose }: { id: string; onClose: () => void }) {
  const { mode, data } = useStore();
  const box = useRef<HTMLDialogElement>(null);
  const [found, setFound] = useState<Explain | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [attempt, setAttempt] = useState(0);
  const recorded = mode === "recorded" || !!data?.replay;

  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null;
    box.current?.showModal();
    return () => opener?.focus();
  }, []);
  useEffect(() => {
    let stop = false;
    setFound(null);
    setError(null);
    get<Explain>(`/explain/${encodeURIComponent(id)}`).then(
      (e) => { if (!stop) setFound(e); }, (e) => { if (!stop) setError(e); });
    return () => { stop = true; };
  }, [id, attempt, mode]);

  const unknown = error?.status === 404 || error?.status === 409;
  return (
    <dialog ref={box} className="glass why" onClose={onClose} aria-labelledby="why-title">
      <header>
        <h2 id="why-title">Why was this detected?</h2>
        <span className="why-tag">{recorded ? "Recorded evidence" : "Live evidence"}</span>
        <button type="button" className="icon" aria-label="Close" onClick={() => box.current?.close()}><X /></button>
      </header>
      {found ? <Body e={found} /> : (
        <div className="why-wait" aria-live="polite">
          {error ? <>
            <p><strong>{unknown ? "Naseej has no explanation for this alert." : "The explanation did not load."}</strong></p>
            <p className="quiet">{error.message}</p>
            <button type="button" className="act" onClick={() => setAttempt((n) => n + 1)}>Try again</button>
          </> : <p>Loading the evidence...</p>}
        </div>)}
    </dialog>);
}

function Body({ e }: { e: Explain }) {
  const { event, rule } = e;
  const [active, setActive] = useState<string | null>(null);
  const [copied, setCopied] = useState("");
  const scroller = useRef<HTMLDivElement>(null);
  const jump = (to: string) => {
    const target = scroller.current?.querySelector<HTMLElement>(to);
    target?.scrollIntoView({ block: "start" });
    target?.focus({ preventScroll: true });
  };
  const raw = JSON.stringify(event.raw, null, 2);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(raw);
      setCopied("Copied.");
    } catch {
      setCopied("Copying failed. Select the text and copy it by hand.");
    }
  };
  const attack = rule.technique && ATTACK[rule.technique.id];
  const from = e.actor ?? (event.src || NONE), to = e.victim ?? (event.dst || NONE);
  const title = attack ? `Signs of ${inText(attack.name)} from ${from} to ${to}.` : `A ${ENGINE[rule.engine]} rule noticed traffic from ${from} to ${to}.`;
  const address = (name: string | null, ip: string, port: number | null) =>
    `${name && name !== ip ? `${name}, ` : ""}${ip || NONE}${port === null ? "" : ` port ${port}`}`;
  const facts: [string, string | number | null][] = [
    ["Name", rule.name], ["SID", rule.sid], ["Revision", rule.rev], ["Engine", ENGINE[rule.engine]], ["Category", rule.category],
    ["Severity", rule.severity === null ? null : SEVERITY[rule.severity] ?? rule.severity],
    ["Technique", rule.technique && `${rule.technique.id} ${rule.technique.name}`], ["Ruleset", rule.ruleset],
    ["Enabled", rule.enabled === null ? null : rule.enabled ? "Yes" : "No"], ["Origin", rule.origin],
  ];
  const section = (key: (typeof SECTIONS)[number][0]) => ({ id: `why-${key}`, tabIndex: -1 });

  return (
    <div className="why-scroll" ref={scroller}>
      <nav aria-label="Sections">
        {SECTIONS.map(([key, name]) => <button key={key} type="button" className="link" onClick={() => jump(`#why-${key}`)}>{name}</button>)}
      </nav>
      <div className="why-body">
        <section {...section("happened")}>
          <h3>What happened</h3>
          {e.own_test && <p className="why-own"><strong>This was our own harmless test.</strong> {e.own_test}</p>}
          <p className="why-title">{title}</p>
          <dl>
            <dt>Time</dt><dd><time>{day(event.ts)}, {clock(event.ts, true)}</time></dd>
            <dt>From</dt><dd>{address(e.actor, event.src, event.sport)}</dd>
            <dt>To</dt><dd>{address(e.victim, event.dst, event.dport)}</dd>
            <dt>Engine</dt><dd>{ENGINE[event.engine]}</dd>
            <dt>Severity</dt><dd>{SEVERITY[event.severity] ?? NONE}</dd>
            <dt>Source</dt><dd>{e.source || NONE}</dd>
          </dl>
        </section>

        <section {...section("fired")}>
          <h3>Why the rule fired</h3>
          {e.why.length ? e.why.map((line, i) => <p key={i} className="why-large">{line}</p>) : <p className="quiet">{NONE}</p>}
        </section>

        <section {...section("proof")}>
          <h3>The proof</h3>
          <div className="why-proof">
            <div>
              <h4>What the sensor saw</h4>
              {!e.evidence.length && <p className="quiet">{NONE}</p>}
              {e.evidence.map((block, i) => <figure key={i}>
                <figcaption>{block.label}</figcaption>
                <pre>{segments(block.text, block.marks).map((s, j) => s.marks.length ? <mark key={j}>{s.text}</mark> : <Fragment key={j}>{s.text}</Fragment>)}</pre>
              </figure>)}
            </div>
            <div>
              <h4>What the rule asked for</h4>
              {!e.parts.length && <p className="quiet">The record does not list the conditions of this rule.</p>}
              <ul className="why-checks">{e.parts.map((part, i) => (
                <li key={i} className={part.evidence === null ? "why-unseen" : undefined} onMouseEnter={() => setActive(part.rule_text)}>
                  {part.evidence === null ? <Minus aria-hidden /> : <Check aria-hidden />}
                  <div>
                    <p><strong>{part.plain}</strong></p>
                    <code>{part.rule_text}</code>
                    <p className={part.evidence === null ? "quiet" : undefined}>{part.evidence === null ? "The record does not show this part" : <>Seen: <span className="why-seen">{part.evidence}</span></>}</p>
                    {rule.text?.includes(part.rule_text) && <button type="button" className="link" onFocus={() => setActive(part.rule_text)} onClick={() => { setActive(part.rule_text); jump("mark.why-on"); }}>Show in the rule</button>}
                  </div>
                </li>))}</ul>
            </div>
          </div>
        </section>

        <section {...section("rule")}>
          <h3>The rule</h3>
          <dl>{facts.map(([k, v]) => <Fragment key={k}><dt>{k}</dt><dd className={v === null ? "quiet" : undefined}>{v ?? NONE}</dd></Fragment>)}</dl>
          <h4>Original rule text</h4>
          {rule.text ? <RuleText text={rule.text} parts={e.parts} active={active} /> : <p className="quiet">{rule.why_no_text ?? NONE}</p>}
        </section>

        <section {...section("false")}>
          <h3>Could it be a false positive?</h3>
          <p className="why-large">{e.own_test ? "No attack happened: this was our own test." : LIKELY[e.false_positive.likely]}</p>
          <ul className="why-list">{e.false_positive.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
          <h4>What to check next</h4>
          {e.next_steps.length ? <ol>{e.next_steps.map((s, i) => <li key={i}>{s}</li>)}</ol> : <p className="quiet">{NONE}</p>}
        </section>

        <section {...section("filters")}>
          <h3>Filters and grouping</h3>
          {FILTERS.map(([key, name, means]) => <div key={key} className="why-group">
            <h4>{name}</h4>
            <p className="quiet">{means}</p>
            {e.filters[key].length ? <ul className="why-list">{e.filters[key].map((f, i) => <li key={i}>{f}</li>)}</ul> : <p>None in the record.</p>}
          </div>)}
        </section>

        <section {...section("technical")}>
          <h3>Technical evidence</h3>
          <details>
            <summary className="link">Event fields</summary>
            <table><tbody>{e.fields.map((f, i) => <tr key={i}><th scope="row">{f.label}</th><td className={f.value === null ? "quiet" : undefined}>{f.value ?? NONE}</td></tr>)}</tbody></table>
          </details>
          <details>
            <summary className="link">Related Zeek logs</summary>
            <Related rows={e.related.filter((r) => r.engine === "zeek")} />
          </details>
          <details>
            <summary className="link">Original raw alert</summary>
            <p><button type="button" className="plain" onClick={copy}><Copy />Copy</button> <span aria-live="polite">{copied}</span></p>
            <pre>{raw}</pre>
          </details>
        </section>
      </div>
    </div>);
}

function Related({ rows }: { rows: NEvent[] }) {
  if (!rows.length) return <p className="quiet">None in the record.</p>;
  return <ul className="why-list">{rows.map((r) => <li key={r.id}>
    <details>
      <summary><time>{clock(r.ts, true)}</time> {r.dataset} {r.name} <span className="quiet">{r.src} to {r.dst || NONE}</span></summary>
      <pre>{JSON.stringify(r.raw, null, 2)}</pre>
    </details>
  </li>)}</ul>;
}
