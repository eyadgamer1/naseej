import type { Cell, Knot, State } from "./api.ts";

export const SHORT: Record<string, string> = {
  T1046: "Scan", T1110: "SSH", T1190: "Web", "T1071.001": "Beacon", "T1071.004": "DNS", T1105: "Download", "T1021.002": "SMB",
  "T1048.003": "Exfil",
};
export const STATE_WORD: Record<State, string> = {
  proven: "Protected", stale: "Test again", untested: "Not tested", blind: "Missed", down: "Sensor off",
};
export const MEANS: Record<State, string> = {
  proven: "We sent a test attack and the alert arrived. We would notice this attack.",
  stale: "This worked before, but the test is too old or something changed.",
  untested: "Nobody has tested this yet, so we do not know.",
  blind: "We sent a test attack and no alert arrived in time.",
  down: "The sensor for this attack is not sending data.",
};
/** The attacks in plain words, in the order of the columns. */
export const ATTACK: Record<string, { name: string; means: string }> = {
  T1046: { name: "Network scan", means: "somebody tries many ports to find open services." },
  T1110: { name: "Password guessing", means: "somebody tries many passwords to log in over SSH." },
  T1190: { name: "Web injection", means: "somebody hides database commands in a web address." },
  "T1071.001": { name: "Beaconing", means: "an infected device calls its attacker again and again over the web." },
  "T1071.004": { name: "DNS tunnel", means: "data is hidden inside name lookups." },
  T1105: { name: "Tool download", means: "a device downloads a program for the attacker." },
  "T1021.002": { name: "Admin share", means: "somebody opens the hidden administrator folder of a file server." },
  "T1048.003": { name: "Data theft", means: "private data leaves a device without encryption." },
};
/** What an alert group is about: its most severe alert decides, like for the title. */
export function about(t: Pick<Knot, "marks" | "actor_name">): string {
  const known = t.marks.filter((m) => m.technique && ATTACK[m.technique]).sort((x, y) => x.severity - y.severity || y.count - x.count);
  return known.length ? ATTACK[known[0].technique!].name : t.actor_name === "the sensor itself" ? "Message from a sensor" : "Other alert";
}
/** A name in the middle of a sentence: only the first letter changes, and DNS stays DNS. */
export const inText = (name: string) => (/^[A-Z]{2}/.test(name) ? name : name[0].toLowerCase() + name.slice(1));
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
  const total = cells.length, missed = n("blind"), stale = n("stale"), untested = n("untested");
  if (down.length) {
    const who = list(down.map((d) => (d === "zeek" ? "Zeek" : "Suricata")));
    return `${who} ${down.length > 1 ? "are" : "is"} off. Some attacks would go unnoticed right now.`;
  }
  if (!total) return "No devices are being watched yet.";
  if (n("proven") === total) return `All ${total} checks are protected.`;
  return [`${n("proven")} of ${total} checks are protected.`, missed && `${missed} missed a test attack.`, stale && `${stale} ${stale === 1 ? "needs" : "need"} a new test.`,
    untested && `${untested} ${untested === 1 ? "is" : "are"} not tested yet.`].filter(Boolean).join(" ");
}
