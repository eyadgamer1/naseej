import type { Cell, Knot, State, Thread } from "./api.ts";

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
/** The attacks found in a group, most severe first. */
export function techniques(marks: Knot["marks"]): string[] {
  const known = marks.filter((m) => m.technique && ATTACK[m.technique]).sort((x, y) => x.severity - y.severity || y.count - x.count);
  return [...new Set(known.map((m) => m.technique!))];
}
/** What an alert group is about: its most severe alert decides, like for the title. */
export function about(t: Pick<Knot, "marks" | "actor_name">): string {
  const first = techniques(t.marks)[0];
  return first ? ATTACK[first].name : t.actor_name === "the sensor itself" ? "Message from a sensor" : "Other alert";
}
export const severityWord = (severity: number) => (severity <= 1 ? "High" : severity === 2 ? "Medium" : "Low");

const STEPS: Record<string, string[]> = {
  T1046: ["Check that you know the scanning device and whether a scan was planned.", "Look in the raw records for the ports that answered.", "If nobody planned it, disconnect that device and find out who uses it."],
  T1110: ["On the target, check the login log for a successful login after the failed ones.", "If one succeeded, change that password and end open sessions.", "Block the source and allow SSH logins with keys only."],
  T1190: ["Open the web request in the raw records and check what the server answered.", "Check the web server and database logs for the same time.", "Block the source and fix how that page handles input."],
  "T1071.001": ["Find the program on the device that makes these calls.", "Disconnect the device if you cannot explain the calls.", "Block the address it calls and check if other devices call it."],
  "T1071.004": ["Read the looked up names in the raw records. Long random parts can carry data.", "Find the program on the device that sends these lookups.", "Block the domain and check what data the device holds."],
  T1105: ["Check which file was downloaded and where it came from.", "On the device, check whether the file was run.", "If nobody expected it, disconnect the device and keep a copy of the file for study."],
  "T1021.002": ["Ask whether an administrator did this on purpose.", "Check which account was used and which files were touched.", "If nobody expected it, disable that account and disconnect the source device."],
  "T1048.003": ["Find out from the raw records what data was sent.", "Disconnect the sending device to stop the transfer.", "Tell the person responsible for that data. It may have to be reported."],
};
/** Three things to do next, for the attack of this kind. */
export const nextSteps = (technique: string | undefined): string[] => STEPS[technique ?? ""] ?? [
  "Check that you know both devices and expected this traffic.", "Open the raw records and read what was sent.",
  "If you cannot explain it, disconnect the source device and ask for help."];

/** An honest word on whether a group may be a false alarm, from the evidence against it. */
export function falseAlarm(t: Pick<Thread, "canary" | "severity" | "against">): { word: string; text: string } {
  if (t.canary) return { word: "Likely", text: "This was our own harmless test, not a real attack." };
  if (!t.against.length) return { word: "Nothing here points to it", text: "That does not prove that this is an attack." };
  return t.severity > 2 || t.against.length > 1
    ? { word: "Likely", text: "Several things, or only low alerts, point to a harmless cause." }
    : { word: "Possible", text: "One thing points to a harmless cause." };
}

export type Filters = { severity: number; sensor: string; query: string };
/** What the alert records of a group say: its sensors, and its rule names and SIDs. */
export type Seen = { engines: string[]; rules: string };
export function matches(t: Thread, f: Filters, seen: Seen): boolean {
  if (f.severity && Math.min(3, t.severity) !== f.severity) return false;
  if (f.sensor && !seen.engines.includes(f.sensor)) return false;
  const words = [t.title, about(t), ...techniques(t.marks).map((k) => ATTACK[k].name), t.actor, t.actor_name, ...t.targets, ...t.target_names, seen.rules];
  return words.join("\n").toLowerCase().includes(f.query.trim().toLowerCase());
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
