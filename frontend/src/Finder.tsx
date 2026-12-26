import { useEffect, useMemo, useRef, useState } from "react";
import type { ClothData } from "./api.ts";
import { useStore } from "./store.tsx";
import { clock } from "./words.ts";

type Item = { text: string; hint: string; run: () => void };

export function Finder({ data, go, onClose }: { data: ClothData; go: (h: string) => void; onClose: () => void }) {
  const { start } = useStore();
  const box = useRef<HTMLDialogElement>(null);
  const [q, setQ] = useState("");
  const [at, setAt] = useState(0);
  useEffect(() => { box.current?.showModal(); }, []);
  const items = useMemo<Item[]>(() => [
    ...[["Dashboard", "/"], ["Cloth", "/cloth"], ["Validate", "/validate"], ["Alerts", "/threads"], ["Rules", "/rules"], ["Tuning", "/tuning"], ["Attack Lab", "/lab"], ["Presentation Mode", "/present"]].map(([t, h]) => ({ text: `Go to ${t}`, hint: "Page", run: () => go(h) })),
    ...data.hosts.map((h) => ({ text: h.name, hint: `Device, ${h.ip}`, run: () => go(`/cloth/host/${h.name}`) })),
    ...data.knots.filter((k) => !k.canary).map((k) => ({ text: k.title, hint: `Alert, ${clock(k.end)}, from ${k.actor_name}`, run: () => go(`/threads/${k.id}`) })),
    ...data.cells.map((c) => ({ text: `${c.name} on ${c.host}`, hint: "Check", run: () => go(`/at/${c.host}/${c.technique}`) })),
    ...(data.replay ? [] : data.cells.map((c) => ({ text: `Test ${c.name} on ${c.host}`, hint: "Action", run: () => { start("/canary", { host: c.host, technique: c.technique }); go(`/at/${c.host}/${c.technique}`); } }))),
    ...(data.replay ? [] : Object.values(data.techniques).map((t) => ({ text: `Run ${t.name}`, hint: "Action", run: () => { start("/sim", { scenario: t.scenario }); } }))),
  ], [data, go, start]);
  const words = q.toLowerCase().split(/\s+/).filter(Boolean);
  const found = items.filter((i) => words.every((w) => (i.text + " " + i.hint).toLowerCase().includes(w))).slice(0, 12);
  const pick = (i?: Item) => { if (i) { box.current?.close(); i.run(); } };
  return (
    <dialog ref={box} className="finder" onClose={onClose} aria-label="Find a device, an alert or an action">
      <input autoFocus role="combobox" aria-expanded aria-controls="found" aria-activedescendant={found[at] ? `f${at}` : undefined} aria-label="Find a device, an alert or an action"
        placeholder="Find a device, an alert or an action" value={q} onChange={(e) => { setQ(e.target.value); setAt(0); }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown") { e.preventDefault(); setAt(Math.min(found.length - 1, at + 1)); }
          if (e.key === "ArrowUp") { e.preventDefault(); setAt(Math.max(0, at - 1)); }
          if (e.key === "Enter") { e.preventDefault(); pick(found[at]); }
        }} />
      <ul id="found" role="listbox" aria-label="Results">{found.map((i, n) => <li key={i.text + i.hint + n} id={`f${n}`} role="option" aria-selected={n === at} onClick={() => pick(i)} onMouseMove={() => setAt(n)}>{i.text}<span>{i.hint}</span></li>)}</ul>
      {!found.length && <p>Nothing matches “{q}”. Try a device name such as {data.hosts[0]?.name}.</p>}
    </dialog>);
}
