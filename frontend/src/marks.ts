export type Segment = { text: string; marks: number[] };

/** Cuts text at every mark border. Offsets count characters (as the backend does). Each segment lists the marks that cover it. */
export function segments(text: string, marks: [number, number][]): Segment[] {
  const chars = Array.from(text);
  const clamp = (n: number) => Math.min(Math.max(n, 0), chars.length);
  const ranges = marks.map(([a, b]) => [clamp(a), clamp(b)]);
  const cuts = [...new Set([0, chars.length, ...ranges.filter(([a, b]) => a < b).flat()])].sort((a, b) => a - b);
  return cuts.slice(1).map((end, i) => ({
    text: chars.slice(cuts[i], end).join(""),
    marks: ranges.flatMap(([a, b], n) => (a <= cuts[i] && b >= end ? [n] : [])),
  }));
}

/** A Suricata rule cut after "(" and after each option. Quoted text is never cut. The pieces join back to the input. */
export function options(text: string): string[] {
  return text.match(/(?:"(?:\\[\s\S]|[^"\\])*"|[^";(])*(?:[;(]\s*|$)|[\s\S]+/g)?.filter(Boolean) ?? [];
}
