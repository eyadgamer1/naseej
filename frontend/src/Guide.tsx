import { useEffect, useRef, useState } from "react";
import { get } from "./api.ts";
import { useStore } from "./store.tsx";
import { clock, day } from "./words.ts";

type Step = { at: number; text: string; hash: string; hours?: number; show?: string };

/** Walks through a recording. Each step moves the clock to a recorded moment; nothing on screen is staged. */
export function Guide({ go }: { go: (h: string) => void }) {
  const { setNow, setHours } = useStore();
  const [steps, setSteps] = useState<Step[]>([]);
  const [i, setI] = useState(0);
  useEffect(() => { get<{ steps: Step[] }>("/replay").then((r) => setSteps(r.steps)); }, []);
  useEffect(() => () => { setNow(undefined); setHours(24); }, []); // a page left open must not show the past as live
  const s = steps[i];
  const moved = useRef(false); // a link to one place in the recording is respected until the person moves on
  useEffect(() => {
    if (!s) return;
    setHours(s.hours ?? 3);
    setNow(s.at);
    if (moved.current || location.hash.length < 3) go(s.hash);
  }, [s]);
  // Some steps are about a part further down the same page. It may still be loading.
  useEffect(() => {
    if (!moved.current) return;
    if (!s?.show) { scrollTo(0, 0); return; }
    const look = setInterval(() => {
      const part = document.querySelector(s.show!);
      if (part) { clearInterval(look); part.scrollIntoView({ block: "center" }); }
    }, 100);
    return () => clearInterval(look);
  }, [s]);
  const move = (to: number) => { moved.current = true; setI(to); };
  if (!s) return null;
  return (
    <section className="guide" aria-label="Guided replay">
      <p aria-live="polite">{s.text}</p>
      <p className="quiet">Recorded {day(s.at)}, {clock(s.at, true)}. Step {i + 1} of {steps.length}.</p>
      <div className="row"><button className="plain" disabled={!i} onClick={() => move(i - 1)}>Back</button>
        <button className="act" onClick={() => move((i + 1) % steps.length)}>{i + 1 < steps.length ? "Next" : "Start again"}</button></div>
    </section>);
}
