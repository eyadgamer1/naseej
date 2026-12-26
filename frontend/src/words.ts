import type { Cell, State } from "./api.ts";

export const SHORT: Record<string, string> = {
  T1046: "Scan", T1110: "SSH", T1190: "Web", "T1071.001": "Beacon", "T1071.004": "DNS", T1105: "Download", "T1021.002": "SMB",
  "T1048.003": "Exfil",
};
export const STATE_WORD: Record<State, string> = {
  proven: "Proven", stale: "Stale", untested: "Untested", blind: "Missed", down: "No signal",
};
export function ago(seconds: number): string {
  if (seconds < 60) return "less than a minute ago";
  const [n, unit] = seconds < 3600 ? [Math.floor(seconds / 60), "minute"] : seconds < 172800 ? [Math.floor(seconds / 3600), "hour"] : [Math.floor(seconds / 86400), "day"];
  return `${n} ${unit}${n === 1 ? "" : "s"} ago`;
}
export function clock(ts: number, withSeconds = false): string {
  return new Date(ts * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit", second: withSeconds ? "2-digit" : undefined });
}
export const day = (ts: number) => new Date(ts * 1000).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" });
export function span(seconds: number): string {
  if (seconds < 90) return `${Math.round(seconds)} seconds`;
  return seconds < 5400 ? `${Math.round(seconds / 60)} minutes` : `${Math.round(seconds / 3600)} hours`;
}
export const plural = (n: number, noun: string) => `${n} ${noun}${n === 1 ? "" : "s"}`;
export function list(items: string[]): string {
  return items.length < 2 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`;
}

/** The one line a tired person should read first. */
export function headline(cells: Pick<Cell, "state">[], down: string[]): string {
  const n = (s: State) => cells.filter((c) => c.state === s).length;
  const total = cells.length, proven = n("proven");
  if (down.length) {
    const who = list(down.map((d) => (d === "zeek" ? "Zeek" : "Suricata")));
    return `${who} ${down.length > 1 ? "have" : "has"} gone silent. A quiet screen means nothing right now.`;
  }
  if (!total) return "No hosts are being watched yet.";
  if (proven === total) return "Everything is proven. If it is quiet, it is quiet.";
  const missed = n("blind");
  const start = proven ? `Silence can be trusted in ${proven} of ${total} places.` : "Silence cannot be trusted anywhere yet.";
  return missed ? `${start} ${missed} would miss an attack.` : start;
}
