import { ChevronLeft, ChevronRight, ChevronUp, ChevronDown, RotateCcw } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { get } from "./api.ts";
import { useStore } from "./store.tsx";
import { clock, day } from "./words.ts";

type Step = { at: number; text: string; hash: string; hours?: number; show?: string };

/** Walks through a recording. Each step moves the clock to a recorded moment; nothing on screen is staged. */
export function Guide({ go }: { go: (h: string) => void }) {
  const { setNow, setHours } = useStore();
  const [steps, setSteps] = useState<Step[]>([]);
  const [compact, setCompact] = useState(false);
  const [i, setI] = useState(0);
  useEffect(() => { get<{ steps: Step[] }>("/replay").then((r) => setSteps(r.steps)); }, []);
  useEffect(() => () => { setNow(undefined); setHours(3); }, []); // a page left open must not show the past as live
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
      <div className="guide-core">
        <div className="step">
          <button className="icon" aria-label={compact ? "Expand replay" : "Minimize replay"} aria-expanded={!compact}
            onClick={() => setCompact(!compact)}>{compact ? <ChevronUp /> : <ChevronDown />}</button>
          <div><strong>Step {i + 1} of {steps.length}.</strong>
            <div className="progress" aria-hidden="true">{steps.map((_, k) => <i key={k} className={k <= i ? "filled" : ""} />)}</div>
          </div>
        </div>
        <div className="narrative" hidden={compact}>
          <p aria-live="polite">{s.text}</p>
          <p className="quiet">Recorded {day(s.at)}, {clock(s.at, true)}</p>
        </div>
        <div className="row">
          <button className="plain" disabled={!i} onClick={() => move(i - 1)}><ChevronLeft />Back</button>
          <button className="act" onClick={() => move((i + 1) % steps.length)}>
            {i + 1 < steps.length ? <>Next<ChevronRight /></> : <>Start again<RotateCcw /></>}
          </button>
        </div>
      </div>
    </section>);
}
