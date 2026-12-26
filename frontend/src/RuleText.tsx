import { Fragment } from "react";
import type { RulePart } from "./api.ts";
import { options, segments } from "./marks.ts";
import "./why.css";

/** The original rule text. Only spans and marks are added, so copying it gives the exact original. */
export function RuleText({ text, parts = [], active = null }: { text: string; parts?: RulePart[]; active?: string | null }) {
  const found = parts.flatMap((p) => {
    const at = p.rule_text ? text.indexOf(p.rule_text) : -1;
    if (at < 0) return [];
    const start = Array.from(text.slice(0, at)).length;
    return [{ range: [start, start + Array.from(p.rule_text).length] as [number, number], on: p.rule_text === active }];
  });
  const draw = (piece: string, from: number) =>
    segments(piece, found.map((f) => [f.range[0] - from, f.range[1] - from])).map((s, i) => s.marks.length
      ? <mark key={i} className={s.marks.some((n) => found[n].on) ? "why-on" : undefined}>{s.text}</mark>
      : <Fragment key={i}>{s.text}</Fragment>);

  // Zeek scripts have their own lines. Only one-line Suricata rules are wrapped option by option.
  if (!/^\s*(alert|drop|reject|pass)\s/.test(text)) return <pre className="why-rule">{draw(text, 0)}</pre>;
  let from = 0;
  return (
    <pre className="why-rule">{options(text).map((option, i) => {
      const at = from, body = option.trimEnd();
      from += Array.from(option).length;
      return <Fragment key={i}><span className="why-option">{draw(body, at)}</span>{option.slice(body.length)}</Fragment>;
    })}</pre>);
}
