import "@fontsource-variable/alexandria/wght.css";
import "@fontsource/ibm-plex-mono/latin-400.css";
import "./styles.css";
import "./shell.css";
import { Bell, FlaskConical, Keyboard, LayoutDashboard, ListChecks, Moon, Presentation, Radio, Rewind, ScrollText, Search, Sun } from "lucide-react";
import { Component, useCallback, useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { Connection, ConnectionBanner } from "./Connection.tsx";
import { Finder } from "./Finder.tsx";
import { Guide } from "./Guide.tsx";
import { ClothPlace } from "./places/ClothPlace.tsx";
import { StatusPlace } from "./places/StatusPlace.tsx";
import { LabPlace } from "./places/LabPlace.tsx";
import { PresentPlace } from "./places/PresentPlace.tsx";
import { RulesPlace } from "./places/RulesPlace.tsx";
import { ThreadsPlace } from "./places/ThreadsPlace.tsx";
import { TuningPlace } from "./places/TuningPlace.tsx";
import { ValidatePlace } from "./places/ValidatePlace.tsx";
import { Shuttle } from "./Shuttle.tsx";
import { StoreProvider, useHash, useStore } from "./store.tsx";
import { WhyPanel } from "./WhyPanel.tsx";
import { span } from "./words.ts";

const PLACES = [["Dashboard", "/"], ["Validate", "/validate"], ["Alerts", "/threads"], ["Rules", "/rules"], ["Attack Lab", "/lab"]] as const;
const NAV_ICONS = [LayoutDashboard, ListChecks, Bell, ScrollText, FlaskConical];
const KEYS = [["1 to 5", "Go to Dashboard, Validate, Alerts, Rules or Attack Lab"], ["Ctrl+K", "Find a device, an alert or an action"], ["Tab", "Move to the next button"], ["Enter", "Open it"], ["Arrow keys", "In the cloth: move along the top"], ["Esc", "Go back"], ["?", "Show these shortcuts"]];

function App() {
  const { data, error, live, jobs, note, say, mode, why, closeWhy, presenting } = useStore();
  const [hash, set] = useHash();
  const go = useCallback(set, []);
  const [finding, setFinding] = useState(false);
  const help = useRef<HTMLDialogElement>(null);
  const path = hash.split("/").map(decodeURIComponent);
  const first = path[1]?.split("?")[0];
  const place = first === "thread" ? "threads" : ["validate", "threads", "rules", "tuning", "lab"].includes(first) ? first : ""; // the replay links to /thread/<id>
  const tab = "/" + (place === "tuning" ? "rules" : place);

  useEffect(() => {
    const on = (e: KeyboardEvent) => {
      if (presenting || document.querySelector("dialog[open]")) return;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setFinding(true); return; }
      if (e.ctrlKey || e.metaKey || e.altKey || (e.target as HTMLElement).closest("input, select, textarea, dialog")) return;
      if (e.key === "?") help.current?.showModal();
      if ("12345".includes(e.key)) go(PLACES[Number(e.key) - 1][1]);
    };
    addEventListener("keydown", on);
    return () => removeEventListener("keydown", on);
  }, [go, presenting]);

  // The button that switched the evidence may be gone afterwards. The connection label says what is shown now.
  const shown = useRef(mode);
  useEffect(() => {
    if (shown.current === mode) return;
    shown.current = mode;
    document.querySelector<HTMLElement>(".cn-pill")?.focus({ preventScroll: true });
  }, [mode]);

  // Switching pages should never leave the next page scrolled past its heading.
  useEffect(() => { scrollTo(0, 0); }, [place, place === "threads" ? path[2] : undefined]);

  // Keep the last row reachable even when the guided replay wraps on a phone.
  const foot = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const observer = new ResizeObserver(([entry]) =>
      document.documentElement.style.setProperty("--foot", `${entry.contentRect.height}px`));
    observer.observe(foot.current!);
    return () => observer.disconnect();
  }, []);

  // Tell the result of a finished job once, in words.
  const told = useRef(new Set<string>());
  useEffect(() => {
    for (const j of jobs) {
      if (j.state === "running" || told.current.has(j.id)) continue;
      const fresh = Date.now() / 1000 - (j.ended ?? 0) < 5;
      told.current.add(j.id);
      if (!fresh || (j.kind === "canary" && location.hash.startsWith("#/validate"))) continue; // that page shows the result itself
      if (j.state === "failed") say(`${j.title} failed. ${j.error}`, true);
      else if (j.kind === "canary") say(j.result.seen ? `The alert arrived after ${j.result.latency} seconds.` : j.result.error ?? "No alert arrived in time. Test once more: Security Onion may be slow.", !j.result.seen);
      else if (j.kind === "sim") say(j.result.ok ? `${j.result.title} finished.` : `${j.result.title}: the command failed. ${j.result.error ?? ""}`, !j.result.ok);
      else if (j.kind === "fray") say(j.result.parity === "differs" ? "Our copy of the sensor gives other alerts, so there is no score." : `Variations tested: held ${j.result.held} of ${j.result.total}.`);
    }
  }, [jobs, say]);

  return (
    <>
      <a className="skip" href="#main" onClick={(e) => { e.preventDefault(); document.querySelector("main")?.querySelector<HTMLElement>("button, a, select")?.focus(); }}>Skip to the content</a>
      {!presenting && <header className="top">
        <div className="bar">
          <a className="name" href="#/"><img width="36" height="36" src="/icon.svg" alt="" />Naseej</a>
          <nav aria-label="Places">{PLACES.map(([n, h], i) => {
            const Icon = NAV_ICONS[i];
            return <a key={n} href={"#" + h} aria-current={tab === h ? "page" : undefined}><Icon size={17} />{n}</a>;
          })}</nav>
          <div className="status">
            <button className="find" title="Find (Ctrl K)" aria-keyshortcuts="Control+k Meta+k" onClick={() => setFinding(true)}><Search size={17} /><span>Find</span> <kbd>Ctrl K</kbd></button>
            <button className="plain sh-present" title="Presentation Mode" onClick={() => go("/present")}><Presentation size={17} /><span>Presentation Mode</span></button>
            <ThemeButton />
            <button className="icon" aria-label="Show shortcuts" title="Keyboard shortcuts (?)" onClick={() => help.current?.showModal()}><Keyboard /></button>
          </div>
        </div>
        <div className="context">
          <Connection />
          {data && <span className="source"><Radio size={15} />{data.source === "security-onion" ? "Data from Security Onion" : "Data from the dev pipeline, not Security Onion"}</span>}
          {data?.replay && <span className="demo"><Rewind size={14} />Replay of recorded runs</span>}
          {data?.demo && <span className="demo">Demo timing: tests last {span(data.proof_ttl)}</span>}
        </div>
      </header>}
      {!presenting && <ConnectionBanner />}
      {!presenting && !live && <p className="lost" role="alert">Naseej stopped answering. What you see may be old. Check that <code>naseej up</code> is still running.</p>}
      {!presenting && live && error && data && <p className="lost" role="alert">What you see may be old: the newest data could not be loaded. {error}</p>}
      {presenting ? <PresentPlace go={go} /> : <>
      {error && !data && <main id="main"><h1>Naseej cannot load its data</h1><p>{error}</p></main>}
      {!data && !error && <main id="main"><p>Loading.</p></main>}
      {data && (place === "validate" ? <ValidatePlace path={path} go={go} /> : place === "rules" ? <RulesPlace path={path} go={go} /> : place === "threads" ? <ThreadsPlace id={path[2]} go={go} /> : place === "tuning" ? <TuningPlace key={path[2]} data={data} recorded={path[2]} /> : place === "lab" ? <LabPlace replay={data.replay} /> : path[1] === "cloth" ? <ClothPlace data={data} path={path} go={go} /> : <StatusPlace data={data} path={path} go={go} />)}
      </>}
      <div ref={foot} className="foot">{!presenting && <>{data?.replay && <Guide go={go} />}{note && <p className={"note" + (note.bad ? " bad" : "")} role={note.bad ? "alert" : "status"}>{note.text}</p>}<Shuttle jobs={jobs} /></>}</div>
      {why && <WhyPanel id={why} onClose={closeWhy} />}
      {finding && data && <Finder data={data} go={go} onClose={() => setFinding(false)} />}
      <dialog ref={help} aria-label="Shortcuts" className="help"><form method="dialog"><h2>Shortcuts</h2><button className="plain">Close</button></form>
        <dl>{KEYS.map(([k, t]) => <div key={k}><dt><kbd>{k}</kbd></dt><dd>{t}</dd></div>)}</dl></dialog>
    </>);
}

/** If drawing fails, say so instead of leaving an empty page that looks like silence. */
class Safety extends Component<{ children: React.ReactNode }, { error?: Error }> {
  state: { error?: Error } = {};
  static getDerivedStateFromError(error: Error) { return { error }; }
  render() {
    return this.state.error ? <main id="main" role="alert"><h1>The page could not be drawn</h1><p>Nothing on this page can be trusted until it is reloaded. The reason was: {this.state.error.message}</p>
      <p><button className="act" onClick={() => location.reload()}>Reload</button></p></main> : this.props.children;
  }
}

function ThemeButton() {
  const [night, setNight] = useState(() => document.documentElement.dataset.theme !== "day");
  const label = night ? "Switch to day mode" : "Switch to night mode";
  return <button className="icon" title={label} aria-label={label} onClick={() => { const n = !night; setNight(n); document.documentElement.dataset.theme = n ? "night" : "day"; try { localStorage.theme = n ? "night" : "day"; } catch { /* storage may be blocked */ } }}>{night ? <Sun /> : <Moon />}</button>;
}

try { if (localStorage.theme) document.documentElement.dataset.theme = localStorage.theme; } catch { /* storage may be blocked */ }
createRoot(document.getElementById("root")!).render(<Safety><StoreProvider><App /></StoreProvider></Safety>);
