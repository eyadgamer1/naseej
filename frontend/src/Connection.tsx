import { Check, CircleHelp, History, LoaderCircle, Plug, Unplug, X } from "lucide-react";
import { useRef } from "react";
import type { HealthReport } from "./api.ts";
import { useStore } from "./store.tsx";
import { clock, day } from "./words.ts";

type Link = "up" | "down" | "checking" | "dev";
const SAYS: Record<Link, string> = {
  up: "connected to Security Onion", down: "Security Onion is disconnected", checking: "checking the connection", dev: "dev pipeline, not Security Onion",
};
const ICON = { up: Plug, down: Unplug, checking: LoaderCircle, dev: CircleHelp };
const onion = (h: HealthReport | null) => h?.checks.filter((c) => c.id === "security-onion" || c.id === "elasticsearch") ?? [];

/** What the page shows (recorded or not) and, apart from that, how the live connection is. */
export function useConnection() {
  const { mode, data, health, live } = useStore();
  const checks = onion(health);
  const link: Link = mode === "live" && data && !data.replay && data.source !== "security-onion" ? "dev"
    : checks.some((c) => c.ok === false) ? "down" : live && checks.length && checks.every((c) => c.ok) ? "up" : "checking";
  // `naseej demo` serves a recording at the live address. There is no live side to go back to then.
  const onlyRecorded = health?.mode === "recorded" || (mode === "live" && !!data?.replay);
  return { link, onlyRecorded, recorded: mode === "recorded" || onlyRecorded };
}

export function Connection() {
  const { data, health, setMode } = useStore();
  const { link, recorded, onlyRecorded } = useConnection();
  const box = useRef<HTMLDialogElement>(null);
  const Icon = recorded ? History : ICON[link];
  return (
    <>
      <span className="cn" aria-live="polite">
        <button className={`cn-pill ${recorded ? "recorded" : link}`} title="Show the connection checks" aria-haspopup="dialog" onClick={() => box.current?.showModal()}>
          <Icon size={15} />{recorded ? `Recorded evidence${data ? `, ${day(data.now)}` : ""}` : link === "checking" ? "Checking" : `Live: ${SAYS[link]}`}</button>
        {recorded && !onlyRecorded && <>
          <button className="plain cn-back" onClick={() => setMode("live")}>Back to live</button>
          <span className="cn-side">Live side: {SAYS[link]}</span>
        </>}
      </span>
      <dialog ref={box} aria-label="Connection checks" className="cn-box">
        <form method="dialog"><h2>Connection checks</h2><button className="icon" aria-label="Close"><X /></button></form>
        {recorded && <p className="quiet">{onlyRecorded ? "Naseej was started with a recording. It is not connected to a live source." : "You are looking at recorded evidence. These checks are about the live side."}</p>}
        {!health ? <p>Naseej has not answered with its checks yet.</p> : <>
          <ul>{health.checks.map((c) => {
            const Mark = c.ok ? Check : c.ok === false ? X : CircleHelp;
            return <li key={c.id}>
              <span className={"cn-word " + (c.ok ? "good" : c.ok === false ? "loss" : "quiet")}><Mark size={16} />{c.ok ? "OK" : c.ok === false ? "Not OK" : "Unknown"}</span>
              <div><strong>{c.name}</strong> {!c.needed && <span className="quiet">(not needed now)</span>}<p>{c.detail}</p>{!c.ok && c.fix && <p><strong>What to do:</strong> {c.fix}</p>}</div>
            </li>;
          })}</ul>
          <dl>
            <dt>Page build</dt><dd>{health.build.fresh ? "Up to date" : "Older than the code"}. {health.build.detail}{health.build.built != null && ` Built ${day(health.build.built)}, ${clock(health.build.built)}.`}</dd>
            <dt>Served from</dt><dd><code>{health.folder}</code></dd>
            <dt>Checked</dt><dd>{clock(health.checked, true)}</dd>
          </dl>
        </>}
      </dialog>
    </>);
}

/** Only an offer: the page never goes to the recording by itself. */
export function ConnectionBanner() {
  const { health, setMode } = useStore();
  const { link, recorded } = useConnection();
  if (recorded || link !== "down") return null;
  const cause = onion(health).find((x) => x.ok === false);
  return (
    <div className="cn-banner" role="alert">
      <Unplug size={20} />
      <p><strong>Security Onion is disconnected.</strong> New alerts do not arrive, so silence proves nothing now. {cause?.fix ?? cause?.detail}</p>
      <button className="plain" onClick={() => setMode("recorded")}>Look at recorded evidence</button>
    </div>);
}