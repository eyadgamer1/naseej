import { useEffect, useState } from "react";
import type { Job } from "./api.ts";
import { plural, span } from "./words.ts";

/** A shuttle lays one row for each step that has really finished. When a step takes long, it stops and says why. */
export function Shuttle({ jobs }: { jobs: Job[] }) {
  const running = jobs.filter((j) => j.state === "running");
  const job = running.at(-1);
  const [, tick] = useState(0);
  useEffect(() => { if (job) { const t = setInterval(() => tick((n) => n + 1), 1000); return () => clearInterval(t); } }, [job?.id]);
  if (!job) return null;
  const last = job.steps.at(-1), since = Date.now() / 1000 - (last?.ts ?? job.started), stalled = since > 6;
  const finished = Math.max(0, job.steps.length - 1);
  return (
    <div className="shuttle" role="status" aria-label={job.title}>
      <div className="laid" aria-hidden>{Array.from({ length: Math.min(24, finished) }, (_, i) => <i key={i} />)}
        <b key={job.steps.length} className={(stalled ? "stopped" : "") + (job.steps.length % 2 ? " back" : "")} /></div>
      <p><strong>{job.title}</strong> <span>{stalled ? `Waiting for this step, ${span(since)} so far: ${last ? last.text[0].toLowerCase() + last.text.slice(1) : "a free engine"}.` : last ? `${last.text}.` : "Waiting for its turn."}</span>
        {running.length > 1 && <span className="quiet"> {plural(running.length - 1, "more job")} waiting.</span>}</p>
    </div>);
}
