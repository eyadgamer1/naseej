import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { Cell, ClothData, Knot } from "../api.ts";
import { clock, plural, SHORT, STATE_WORD } from "../words.ts";
import { type Dyes, type Layout, layout, paint } from "./paint.ts";

const css = (name: string) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const dyes = (): Dyes => ({
  ground: css("--ground"), ink: css("--ink"), thread: css("--ink-2"), alert: css("--alert"), stale: css("--stale"),
  proven: css("--proven"), shade: css("--shade"),
});
const still = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

type Props = {
  data: ClothData; rowH: number; loosen?: Set<string>; selected?: Cell | null; onSelect?: (c: Cell) => void;
  onHost?: (name: string) => void; pulled?: { knot: Knot; panel: React.ReactNode } | null; onPull?: (k: Knot) => void; compact?: boolean;
};

export function Cloth({ data, rowH, loosen, selected, onSelect, onHost, pulled, onPull, compact }: Props) {
  const box = useRef<HTMLDivElement>(null);
  const view = useRef<HTMLCanvasElement>(null);
  const [width, setWidth] = useState(0);
  const [theme, setTheme] = useState(0);
  const l = useMemo(() => layout(data, Math.max(280, width), rowH), [data, width, rowH]);

  useLayoutEffect(() => {
    const o = new ResizeObserver(([e]) => setWidth(Math.floor(e.contentRect.width)));
    o.observe(box.current!);
    return () => o.disconnect();
  }, []);
  useEffect(() => {
    const bump = () => setTheme((t) => t + 1);
    const m = matchMedia("(prefers-color-scheme: dark)");
    m.addEventListener("change", bump);
    const o = new MutationObserver(bump);
    o.observe(document.documentElement, { attributeFilter: ["data-theme"] });
    return () => { m.removeEventListener("change", bump); o.disconnect(); };
  }, []);

  // The weave is painted once per change. Parting it only moves two halves of that picture, so it stays smooth.
  const woven = useMemo(() => {
    if (!width) return null;
    const c = document.createElement("canvas"), dpr = Math.min(2, devicePixelRatio || 1);
    c.width = l.width * dpr;
    c.height = Math.max(1, l.height * dpr);
    const g = c.getContext("2d")!;
    g.scale(dpr, dpr);
    paint(g, data, l, dyes(), loosen);
    return c;
  }, [data, l, loosen, width, theme]);

  const wide = width >= 700;
  const gap = pulled && wide ? Math.min(760, (width - l.left) * 0.72) : 0;
  const pulledAt = useRef<Knot["marks"][number] | null>(null);
  const mark = pulled && (pulled.knot.marks.find((m) => m === pulledAt.current) ?? pulled.knot.marks[0]);
  const cut = mark ? strandX(mark, data, l) : l.width / 2;
  const part = useRef(0);
  const cutAt = useRef(0);
  if (pulled) cutAt.current = cut;

  useEffect(() => {
    const c = view.current!;
    if (!woven) return;
    c.width = woven.width;
    c.height = woven.height;
    const g = c.getContext("2d")!, k = woven.width / l.width, from = part.current, t0 = performance.now();
    const x = cutAt.current, room = l.width - l.left;
    let frame = 0;
    const draw = (now: number) => {
      const t = still() ? 1 : Math.min(1, (now - t0) / 340), ease = 1 - (1 - t) ** 3;
      const p = (part.current = from + (gap - from) * ease);
      g.clearRect(0, 0, c.width, c.height);
      if (p < 0.5) g.drawImage(woven, 0, 0);
      else {
        // Each half is gathered towards its own edge, like cloth pushed aside, and is never cut off.
        const share = (x - l.left) / room, a = (x - l.left) - p * share, b = (l.width - x) - p * (1 - share);
        const h = c.height;
        g.drawImage(woven, 0, 0, l.left * k, h, 0, 0, l.left * k, h);
        g.drawImage(woven, l.left * k, 0, (x - l.left) * k, h, l.left * k, 0, Math.max(0, a) * k, h);
        g.drawImage(woven, x * k, 0, (l.width - x) * k, h, (l.width - Math.max(0, b)) * k, 0, Math.max(0, b) * k, h);
      }
      if (t < 1) frame = requestAnimationFrame(draw);
    };
    frame = requestAnimationFrame(draw);
    return () => cancelAnimationFrame(frame);
  }, [woven, gap, l]);

  const cells = useMemo(() => new Map(data.cells.map((c) => [`${c.host}/${c.technique}`, c])), [data]);
  const place = useKnots(data, l);
  const escaped = useMemo(() => new Map(data.cells.map((c) => [`${c.host}/${c.technique}`, c.fray?.escaped.length ?? 0])), [data]);
  const share = (cut - l.left) / (l.width - l.left);

  return (
    <div className={"cloth" + (pulled ? " parted" : "") + (l.pitch < 14 ? " fine" : "")} ref={box}>
      {width > 0 && <Heddles {...{ data, l, cells, selected, onSelect, onHost, compact, hidden: !!pulled && wide }} />}
      <div className="weave" style={{ height: l.height }}>
        <canvas ref={view} aria-hidden style={{ width: l.width, height: l.height }} />
        {data.times.map((t, i) => (t - data.step) % (data.times.length > 100 ? 7200 : data.times.length > 40 ? 3600 : 1800) < 1 && (i + 1) * rowH > 18 && (
          <span key={t} className="hour" style={{ top: (i + 1) * rowH }}>{clock(t - data.step)}</span>))}
        <span className="hour now" style={{ top: 0 }}>Now</span>
        {selected && !pulled && <Marker {...{ l, data, selected }} />}
        {!compact && !(pulled && wide) && place.map(({ knot, mark, x, y }) => (
          <button key={knot.id + mark.host + mark.technique} className={"knot" + (knot.canary ? " test" : "")} style={{ left: x, top: y }}
            onClick={() => { pulledAt.current = mark; onPull?.(knot); }} data-knot={knot.id}
            aria-label={`${knot.canary ? "Our own test. " : ""}${SHORT[mark.technique ?? ""] ?? knot.title} on ${mark.host}, ${clock(mark.end)}, ${plural(mark.count, "alert")}. Pull this thread.`}>
            <KnotMark severity={mark.severity} loose={mark.technique ? escaped.get(`${mark.host}/${mark.technique}`) ?? 0 : 0} test={!!knot.canary} />
          </button>))}
        {pulled && wide && <div className="slit" style={{ left: l.left + (cut - l.left) - gap * share, width: gap }}>{pulled.panel}</div>}
      </div>
      {pulled && !wide && <div className="sheet">{pulled.panel}</div>}
    </div>
  );
}

function strandX(mark: Knot["marks"][number], data: ClothData, l: Layout) {
  const strand = l.strands.find((s) => data.hosts[s.host].name === mark.host && s.technique === mark.technique);
  const band = l.bands[data.hosts.findIndex((h) => h.name === mark.host)];
  return strand ? strand.x : band ? (band.x0 + band.x1) / 2 : l.width / 2;
}

function useKnots(data: ClothData, l: Layout) {
  return useMemo(() => {
    const newest = data.times[0] ?? 0, taken: { x: number; y: number }[] = [];
    // Real alerts take the best places; our own tests give way to them, sliding down their strand.
    const all = data.knots.flatMap((knot) => knot.marks.map((mark) => ({ knot, mark })));
    all.sort((a, b) => Number(!!a.knot.canary) - Number(!!b.knot.canary) || a.mark.severity - b.mark.severity);
    return all.map(({ knot, mark }) => {
      const x = strandX(mark, data, l), near = knot.canary ? 13 : 18;
      let y = Math.max(13, ((newest - mark.end) / data.step) * l.rowH);
      for (let n = 0; n < 12 && taken.some((t) => Math.hypot(t.x - x, t.y - y) < near); n++) y += 7;
      taken.push({ x, y });
      return { knot, mark, x, y };
    }).sort((a, b) => a.y - b.y || a.x - b.x);
  }, [data, l]);
}

export function KnotMark({ severity, loose, test }: { severity: number; loose: number; test?: boolean }) {
  const r = severity <= 1 ? 9 : severity === 2 ? 7 : 5;
  if (test) return <svg viewBox="-16 -16 32 32" width="32" height="32" aria-hidden><path className="stitch-under" d="M-5 5L5-5M-5-5L5 5" /><path className="stitch" d="M-5 5L5-5M-5-5L5 5" /></svg>;
  return (
    <svg viewBox="-16 -16 32 32" width="32" height="32" aria-hidden>
      {Array.from({ length: Math.min(8, loose) }, (_, i) => {
        const a = 0.5 + i * 0.8, x = Math.cos(a), y = Math.sin(a);
        return <path key={i} className="fibre" d={`M${x * r} ${y * r}q${x * 3 - y * 3} ${y * 3 + x * 3} ${x * 7} ${y * 7}`} />;
      })}
      <circle r={r + 2} className="halo" />
      <circle r={r} className="ball" />
      <path className="lay" d={`M${-r * 0.75} ${-r * 0.2}Q0 ${-r * 0.9} ${r * 0.75} ${-r * 0.2}M${-r * 0.8} ${r * 0.35}Q0 ${-r * 0.3} ${r * 0.8} ${r * 0.35}`} />
    </svg>
  );
}

/** Small picture of each state, used beside its name so that colour is never the only sign. */
export function Swatch({ state }: { state: Cell["state"] }) {
  return (
    <svg className={`swatch ${state}`} viewBox="0 0 20 14" width="20" height="14" aria-hidden>
      {state === "proven" && <path className="fill" d="M0 0h20v14H0z" />}
      {state === "proven" && <path className="gapline" d="M0 3.5h20M0 7h20M0 10.5h20" />}
      {state === "stale" && <><path className="warp" d="M5 0v14M15 0v14" /><path className="line" d="M0 3q10 3 20 0M0 10q10 3 20 0" /></>}
      {state === "untested" && <path className="warp" d="M4 0v14M10 0v14M16 0v14" />}
      {state === "blind" && <path className="line" d="M4 0q0 3 2 5M10 0v4M16 0q0 2-2 4M4 14q0-3-1-4M10 14v-3M16 14q0-3 1-5" />}
      {state === "down" && <rect className="void" x="1" y="1" width="18" height="12" />}
    </svg>
  );
}

function Marker({ l, data, selected }: { l: Layout; data: ClothData; selected: Cell }) {
  const s = l.strands.find((s) => data.hosts[s.host].name === selected.host && s.technique === selected.technique);
  return s ? <div className="marker" style={{ left: s.x - l.pitch / 2, width: l.pitch, height: l.height }} /> : null;
}

type HeddleProps = Pick<Props, "data" | "selected" | "onSelect" | "onHost" | "compact"> & { l: Layout; cells: Map<string, Cell>; hidden: boolean };

/** The row above the cloth: real buttons, one per strand, that carry the state as text for everybody. */
function Heddles({ data, l, cells, selected, onSelect, onHost, compact, hidden }: HeddleProps) {
  const roomy = l.pitch >= 24 && !compact;
  const all = l.strands.map((s) => `${data.hosts[s.host].name}/${s.technique}`);
  const current = selected ? `${selected.host}/${selected.technique}` : all[0];
  const move = (e: React.KeyboardEvent) => {
    const by = { ArrowRight: 1, ArrowLeft: -1, Home: -1e9, End: 1e9 }[e.key];
    if (!by) return;
    e.preventDefault();
    const i = Math.min(all.length - 1, Math.max(0, all.indexOf(current) + by));
    onSelect?.(cells.get(all[i])!);
    (e.currentTarget.querySelector(`[data-cell="${all[i]}"]`) as HTMLElement)?.focus();
  };
  return (
    <div className={"heddles" + (roomy ? "" : " narrow") + (hidden ? " away" : "")} inert={hidden}>
      {data.hosts.map((h, i) => {
        const b = l.bands[i];
        return onHost && !roomy
          ? <button key={h.name} className="host" style={{ left: b.x0, width: b.x1 - b.x0 }} onClick={() => onHost(h.name)}><span>{h.name}</span></button>
          : <span key={h.name} className="host" style={{ left: b.x0, width: b.x1 - b.x0 }}><span>{h.name}</span></span>;
      })}
      {roomy && (
        <div role="toolbar" aria-label="Places in the cloth. Use the arrow keys to move." onKeyDown={move}>
          {l.strands.map((s, i) => {
            const c = cells.get(all[i])!;
            return (
              <button key={all[i]} data-cell={all[i]} className={"heddle " + c.state} tabIndex={all[i] === current ? 0 : -1}
                aria-pressed={selected === c} aria-label={`${SHORT[s.technique] ?? s.technique}. ${c.sentence} ${STATE_WORD[c.state]}.`}
                style={{ left: s.x - l.pitch / 2, width: l.pitch }} onClick={() => onSelect?.(c)}>
                <span>{SHORT[s.technique] ?? s.technique}</span>
              </button>);
          })}
        </div>)}
    </div>
  );
}
