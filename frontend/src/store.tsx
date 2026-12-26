import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { type ClothData, get, type Job, post } from "./api.ts";

type Store = {
  data: ClothData | null; error: string | null; jobs: Job[]; version: number; live: boolean; now?: number;
  hours: number; setHours: (h: number) => void;
  start: (path: string, body: unknown) => Promise<Job | null>; say: (text: string, bad?: boolean) => void;
  note: { text: string; bad: boolean } | null; setNow: (t: number | undefined) => void;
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

  const say = useCallback((text: string, bad = false) => {
    setNote({ text, bad });
    clearTimeout(timer.current);
    timer.current = window.setTimeout(() => setNote(null), bad ? 12000 : 6000);
  }, []);

  useEffect(() => {
    let stop = false;
    const load = () => get<ClothData>(`/cloth?hours=${hours}${now ? `&now=${now}` : ""}`).then(
      (d) => { if (!stop) { setData(d); setError(null); } }, (e) => { if (!stop) setError(e.message); });
    load();
    const every = setInterval(load, 20000); // proof ages even when nothing happens
    return () => { stop = true; clearInterval(every); };
  }, [version, now, hours]);

  useEffect(() => {
    const s = new EventSource("/api/stream");
    s.onmessage = (m) => {
      const d = JSON.parse(m.data);
      setLive(true);
      setVersion(d.version);
      setJobs(d.jobs);
    };
    s.onerror = () => setLive(false);
    return () => s.close();
  }, []);

  // The acknowledgement may arrive before the event stream catches up.
  // Block repeat clicks (including Finder actions) across that interval.
  const submitting = useRef(new Set<string>());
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

  return <Ctx.Provider value={{ data, error, jobs, version, live, start, say, note, now, setNow, hours, setHours }}>{children}</Ctx.Provider>;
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
