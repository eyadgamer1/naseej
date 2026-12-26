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
  actor: string; targets: string[]; target_names: string[]; alerts: string[]; records: string[];
  for: Evidence[]; against: Evidence[]; missing: Evidence[];
};
export type NEvent = {
  id: string; ts: number; source: string; kind: "alert" | "zeek"; engine: "suricata" | "zeek"; dataset: string; src: string;
  sport: number | null; dst: string; dport: number | null; name: string; sid: number | null; severity: number;
  uid: string | null; raw: Record<string, unknown>;
};
export type Job = {
  id: string; kind: string; title: string; state: "running" | "done" | "failed"; steps: { text: string; ts: number }[];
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

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  let r: Response;
  try {
    r = await fetch("/api" + path, {
      method, headers: { "X-Naseej": "1", "Content-Type": "application/json" }, body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(60_000),
    });
  } catch {
    throw new Error("Naseej is not answering. Check that `naseej up` is still running, then try again.");
  }
  const data = await r.json().catch(() => null);
  if (!r.ok) {
    const d = data?.detail;
    throw new Error(typeof d === "string" ? d : Array.isArray(d) ? d.map((x: any) => x.msg).join(" ") : `The server answered with error ${r.status}.`);
  }
  return data as T;
}
export const get = <T,>(path: string) => call<T>("GET", path);
export const post = <T,>(path: string, body: unknown) => call<T>("POST", path, body);
export const del = <T,>(path: string) => call<T>("DELETE", path);
