export type State = "proven" | "stale" | "untested" | "blind" | "down";
export type Cell = {
  host: string; technique: string; name: string; state: State; since: number | null; reason: string;
  proven_at: number | null; sentence: string;
  fray: { held: number | null; total: number | null; escaped: string[]; alert: string; parity: string } | null;
};
export type Host = { name: string; ip: string; volume: number[]; states: Record<string, string> };
export type Knot = {
  id: string; title: string; severity: number; start: number; end: number; canary: string | null; escaped: number;
  actor_name: string; hosts: string[]; count: number; source: string;
  marks: { host: string; technique: string | null; end: number; severity: number; count: number }[];
};
export type ClothData = {
  now: number; step: number; times: number[]; hosts: Host[]; knots: Knot[]; cells: Cell[]; source: string; demo: boolean;
  proof_ttl: number; techniques: Record<string, { name: string; scenario: string }>; down: string[]; replay: boolean;
};
export type Evidence = { text: string; events: string[] };
export type Thread = Knot & {
  actor: string; targets: string[]; target_names: string[]; alerts: string[]; records: string[]; engines: string[]; rules: string[];
  for: Evidence[]; against: Evidence[]; missing: Evidence[];
};
export type NEvent = {
  id: string; ts: number; source: string; kind: "alert" | "zeek"; engine: "suricata" | "zeek"; dataset: string; src: string;
  sport: number | null; dst: string; dport: number | null; name: string; sid: number | null; severity: number;
  uid: string | null; raw: Record<string, unknown>;
};
export type Job = {
  id: string; kind: string; title: string; state: "running" | "done" | "failed"; steps: { text: string; ts: number }[]; stages?: Stage[];
  result: any; error: string | null; started: number; ended: number | null;
};
export type Variation = {
  id: string; title: string; effect: string; applies: boolean; held?: boolean; others?: string[]; reason?: string;
};
export type Draft = {
  variation: string; idea: string; rule: string; fires_on_original: boolean; closes_gap: boolean;
  false_alerts: Record<string, number>;
};
export type Fray = {
  signature: string; parity: string; held: number | null; total: number | null; variations: Variation[]; escaped: string[];
  drafts: Draft[]; source: string; host: string; only_sensor?: number[]; only_shadow?: number[];
};
export type Loss = {
  scenario: string; title: string; technique: string; source: string; source_ip: string; target: string; target_ip: string;
  still_caught_by: string[];
};
export type Scope = { sid: number; track?: string; ip?: string; count?: number; seconds?: number };
export type Preview = {
  id: string; scope: Scope; words: string; line: string; rule: string | null; fires_in_test_set: boolean;
  benign_removed: number; benign_by_scenario: Record<string, number>; loses: Loss[]; hides: Loss[]; attacks: number;
  benign: number; narrower: null | { scope: Scope; words: string; line: string; benign_removed: number };
  cells: { host: string; technique: string; left: string[] }[];
};
export type Suppression = {
  id: string; active: boolean; owner: string; reason: string; created: number; expires: number; words: string; line: string;
  rule: string | null; hides: Loss[]; ended_why?: string; retest: { ts: number; worse: string[]; error: string | null } | null;
};

/** A step of a validation, as the backend measured it. `ts` is when it finished, or null. */
export type Stage = {
  key: "preparing" | "sent" | "processing" | "received" | "confirmed"; label: string;
  state: "waiting" | "running" | "done" | "failed" | "skipped"; ts: number | null; detail: string | null;
};
/** One finished or running check with a harmless test event. */
export type Validation = {
  run: string; host: string; technique: string; name: string; sent: number; result: "seen" | "missed" | "error" | "running";
  latency: number | null; received: number | null; engines: string[]; events: string[]; error: string | null; source: string;
};
/** One condition of a rule, what it means, and the part of the record that meets it (null: the record does not show it). */
export type RulePart = { rule_text: string; plain: string; evidence: string | null };
export type RuleInfo = {
  key: string; kind: "suricata" | "zeek-script" | "zeek-builtin"; name: string; sid: number | null; rev: number | null;
  engine: "suricata" | "zeek"; category: string | null; severity: number | null; technique: { id: string; name: string } | null;
  text: string | null; origin: string | null; why_no_text: string | null; ruleset: string | null; enabled: boolean | null; ours: boolean;
};
export type RuleRow = RuleInfo & { plain: string; count_24h: number; last_seen: number | null; last_alert: string | null };
export type Explain = {
  event: NEvent; source: string; own_test: string | null; actor: string | null; victim: string | null;
  rule: RuleInfo; parts: RulePart[]; why: string[];
  fields: { label: string; value: string | null }[];
  evidence: { label: string; text: string; marks: [number, number][] }[];
  filters: { rule: string[]; tuning: string[]; dashboard: string[]; correlation: string[] };
  related: NEvent[]; false_positive: { likely: "yes" | "possible" | "unlikely"; reasons: string[] }; next_steps: string[];
};
export type HealthReport = {
  mode: "live" | "recorded"; checked: number; folder: string;
  build: { fresh: boolean; built: number | null; detail: string };
  checks: { id: "backend" | "build" | "docker" | "security-onion" | "elasticsearch" | "suricata" | "zeek"; name: string; ok: boolean | null; needed: boolean; detail: string; fix: string | null }[];
};

export type Mode = "live" | "recorded";
export const PREFIX: Record<Mode, string> = { live: "/api", recorded: "/recorded/api" };
let mode: Mode = "live";
/** The store alone changes this, together with everything it holds. */
export const readFrom = (m: Mode) => { mode = m; };

/** `status` is the HTTP status, or 0 when the server did not answer. */
export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) { super(message); this.status = status; }
}

async function call<T>(method: string, path: string, body?: unknown, from: Mode = mode): Promise<T> {
  if (from === "recorded" && method !== "GET") throw new ApiError("This is recorded evidence, so it is read-only. Go back to live to do this.", 409);
  let r: Response;
  try {
    r = await fetch(PREFIX[from] + path, {
      method, headers: { "X-Naseej": "1", "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(60_000),
    });
  } catch {
    throw new ApiError("Naseej is not answering. Check that `naseej up` is still running, then try again.", 0);
  }
  const data = await r.json().catch(() => null);
  if (!r.ok) {
    const d = data?.detail;
    throw new ApiError(typeof d === "string" ? d : Array.isArray(d) ? d.map((x: any) => x.msg).join(" ") : `The server answered with error ${r.status}.`, r.status);
  }
  return data as T;
}
/** An answer that belongs to the other mode never arrives: recorded data must not appear under the live label, or the reverse. */
async function here<T>(answer: Promise<T>): Promise<T> {
  const asked = mode;
  const settled = await answer.then((d) => () => d, (e) => () => { throw e; });
  return asked === mode ? settled() : new Promise<T>(() => {});
}
export const get = <T,>(path: string) => here(call<T>("GET", path));
export const post = <T,>(path: string, body: unknown) => here(call<T>("POST", path, body));
export const del = <T,>(path: string) => here(call<T>("DELETE", path));
/** The health of the live connection, in both modes. */
export const getHealth = () => call<HealthReport>("GET", "/health", undefined, "live");
