import { Bell, FileSearch, ListChecks, Play, RotateCcw, ScrollText } from "lucide-react";
import { useEffect, useState } from "react";
import { type ClothData, get, type RuleRow } from "./api.ts";
import { useConnection } from "./Connection.tsx";
import { useStore } from "./store.tsx";

/** The way through a demonstration: six actions and the switch between live and recorded evidence. */
export function DemoBar({ data, go, onReset }: { data: ClothData; go: (h: string) => void; onReset: () => void }) {
  const { mode, setMode, setHours, openWhy, closeWhy, say, live, start, now } = useStore();
  const { link, recorded, onlyRecorded } = useConnection();
  const [newest, setNewest] = useState<{ id?: string; why?: string }>({ why: "Looking for the newest alert." });
  const alerts = data.knots.map((k) => k.id + k.count).join(); // read the rules again only when the alerts change
  useEffect(() => {
    let current = true;
    get<RuleRow[]>(`/rules${now ? `?now=${now}` : ""}`).then((rules) => {
      const last = rules.filter((r) => r.ours && r.last_alert).sort((a, b) => (b.last_seen ?? 0) - (a.last_seen ?? 0))[0];
      if (current) setNewest(last ? { id: last.last_alert! } : { why: "Our own rules have no alert yet." });
    }, () => { if (current) setNewest({ why: "The rules could not be read." }); });
    return () => { current = false; };
  }, [alerts, now]);

  const reset = () => {
    setMode("live");
    closeWhy();
    if (!data.replay) setHours(3); // in a replay the current step owns the time
    onReset();
    go("/");
    scrollTo(0, 0);
    say("The view is reset. No data was changed.");
  };
  const noRun = recorded ? "Not possible in recorded evidence." : !live ? "Naseej is not answering." : link === "down" ? "Security Onion is disconnected." : undefined;
  const actions = [
    { Icon: Play, name: "Run Validation", text: "Send one safe test and watch it arrive.", why: noRun, run: () => { void start("/canary", { host: "web-01", technique: "T1190" }); go("/validate/web-01/T1190"); } },
    { Icon: Bell, name: "View Alerts", text: "See what the sensors reported.", run: () => go("/threads") },
    { Icon: ScrollText, name: "View Detection Rules", text: "Read what each rule looks for.", run: () => go("/rules") },
    { Icon: FileSearch, name: "Inspect Evidence", text: "Open the newest alert of our own rules.", why: newest.why, run: () => openWhy(newest.id!) },
    { Icon: ListChecks, name: "View Results", text: "Compare the finished tests.", run: () => go("/validate/results") },
    { Icon: RotateCcw, name: "Reset Demo View", text: "Go back to the start. Data stays.", run: reset },
  ];
  return (
    <section className="demo-bar glass" aria-label="Demonstration">
      <div className="demo-bar-head">
        <h2>Demonstration</h2>
        {!onlyRecorded && <div className="views" role="group" aria-label="Evidence shown">
          <button className="plain" aria-pressed={mode === "live"} onClick={() => setMode("live")}>Live</button>
          <button className="plain" aria-pressed={mode === "recorded"} onClick={() => setMode("recorded")}>Recorded</button>
        </div>}
      </div>
      <ul>{actions.map(({ Icon, name, text, why, run }) => <li key={name}>
        <button disabled={!!why} onClick={run}><Icon size={22} /><span><strong>{name}</strong><span>{why ?? text}</span></span></button>
      </li>)}</ul>
    </section>);
}