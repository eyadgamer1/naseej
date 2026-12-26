import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { type ClothData, get, getHealth, type HealthReport, type Job, type Mode, post, PREFIX, readFrom } from "./api.ts";

type Store = {
  data: ClothData | null; error: string | null; jobs: Job[]; version: number; live: boolean; now?: number;
  hours: number; setHours: (h: number) => void;
  start: (path: string, body: unknown) => Promise<Job | null>; say: (text: string, bad?: boolean) => void;
  note: { text: string; bad: boolean } | null; setNow: (t: number | undefined) => void;
  mode: Mode; setMode: (m: Mode) => void; health: HealthReport | null;
  why: string | null; openWhy: (eventId: string) => void; closeWhy: () => void; presenting: boolean;
};
const Ctx = createContext<Store>(null!);
export const useStore = () => useContext(Ctx);

export function StoreProvider({ children }: { children: React.ReactNode }) {
  const [data, setData] = useState<ClothData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [jobs, setJobs] = useState<Job[]>([]);
  const [version, setVersion] = useState(0);
  const [live, setLive] = useState(true);
  const [note, setNote] = useState<Store["note"]>(null);
  const [now, setNow] = useState<number | undefined>();
  const [hours, setHours] = useState(3);
  const timer = useRef(0);
  const current = useRef<Mode>("live");
  const [mode, showMode] = useState<Mode>("live");
  const [health, setHealth] = useState<HealthReport | null>(null);
  const [why, setWhy] = useState<string | null>(null);
  const [hash] = useHash();
  const presenting = hash.split("/")[1] === "present";
  const submitting = useRef(new Set<string>());

  const openWhy = useCallback((eventId: string) => setWhy(eventId), []);
  const closeWhy = useCallback(() => setWhy(null), []);
  const setMode = useCallback((m: Mode) => {
    if (m === current.current) return;
    current.current = m;
    readFrom(m); // before any effect asks for data again
    submitting.current.clear();
    showMode(m); setData(null); setJobs([]); setNow(undefined); setHours(3); setError(null); setWhy(null); setLive(true); setVersion(0); setNote(null);
  }, []);

  const say = useCallback((text: string, bad = false) => {
    setNote({ text, bad });
    clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setNote(null), bad ? 12000 : 6000);
  }, []);

  const asked = useRef({ key: "", n: 0, got: 0 });
  asked.current.key = `${mode} ${hours} ${now}`;

  useEffect(() => {
    // An answer stays welcome while newer ones are asked for: during a job the version changes faster than one arrives.
    const load = () => {
      const key = asked.current.key, n = ++asked.current.n, ok = () => key === asked.current.key && n > asked.current.got;
      get<ClothData>(`/cloth?hours=${hours}${now ? `&now=${now}` : ""}`).then(
        (d) => { if (ok()) { asked.current.got = n; setData(d); setError(null); } }, (e) => { if (ok()) setError(e.message); });
    };
    load();
    const every = setInterval(load, 20000); // proof ages even when nothing happens
    return () => clearInterval(every);
  }, [version, now, hours, mode]);

  const checked = useRef(0);
  const checkHealth = useCallback(() => {
    checked.current = Date.now();
    getHealth().then(setHealth, () => setHealth(null)); // no answer is "Checking", never an old "connected"
  }, []);
  useEffect(() => { checkHealth(); const every = setInterval(checkHealth, 15000); return () => clearInterval(every); }, [checkHealth]);
  useEffect(() => { if (Date.now() - checked.current > 5000) checkHealth(); }, [version, checkHealth]);

  useEffect(() => {
    const s = new EventSource(`${PREFIX[mode]}/stream`);
    s.onmessage = (m) => {
      const d = JSON.parse(m.data);
      setLive(true);
      setVersion(d.version);
      setJobs(d.jobs);
    };
    s.onerror = () => setLive(false);
    return () => s.close();
  }, [mode]);

  // The acknowledgement may arrive before the event stream catches up.
  // Block repeat clicks (including Finder actions) across that interval.
  const start = useCallback(async (path: string, body: unknown) => {
    const kind = path.slice(1);
    if (data?.replay || !live) {
      say(data?.replay ? "This recording is read-only." : "Wait for Naseej to reconnect.", true);
      return null;
    }
    if (submitting.current.has(path) || jobs.some((j) => j.state === "running" && j.kind === kind)) {
      say("A job of this type is already running.");
      return null;
    }
    submitting.current.add(path);
    try {
      const job = await post<Job>(path, body);
      setJobs((current) => current.some((j) => j.id === job.id) ? current : [job, ...current]);
      return job;
    } catch (e) {
      say((e as Error).message, true);
      return null;
    } finally {
      submitting.current.delete(path);
    }
  }, [say, jobs, live, data?.replay]);

  return <Ctx.Provider value={{ data, error, jobs, version, live, start, say, note, now, setNow, hours, setHours, mode, setMode, health, why, openWhy, closeWhy, presenting }}>{children}</Ctx.Provider>;
}

export function useHash(): [string, (h: string) => void] {
  const [hash, set] = useState(location.hash.slice(1) || "/");
  useEffect(() => {
    const on = () => set(location.hash.slice(1) || "/");
    addEventListener("hashchange", on);
    return () => removeEventListener("hashchange", on);
  }, []);
  return [hash, (h) => { location.hash = h; }];
}
