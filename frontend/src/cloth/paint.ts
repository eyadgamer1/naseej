// Draws the cloth. Everything here is a pure function of its input, so the same data always gives the same weave.
import type { ClothData } from "../api.ts";

export type Letter = "p" | "s" | "u" | "b" | "d";
export type Strand = { host: number; technique: string; x: number };
export type Band = { x0: number; x1: number; first: number; last: number };
export type Layout = { width: number; height: number; pitch: number; rowH: number; strands: Strand[]; bands: Band[]; left: number };
export type Dyes = Record<"ground" | "ink" | "thread" | "alert" | "stale" | "proven" | "shade", string>;

export function layout(data: Pick<ClothData, "hosts" | "times">, width: number, rowH: number): Layout {
  const left = width < 600 ? 40 : 62;
  const count = data.hosts.reduce((n, h) => n + Object.keys(h.states).length, 0);
  const gap = Math.min(26, (width - left) * 0.18 / Math.max(1, data.hosts.length));
  const pitch = (width - left - gap * data.hosts.length) / Math.max(1, count);
  const strands: Strand[] = [], bands: Band[] = [];
  let x = left;
  data.hosts.forEach((h, host) => {
    const first = strands.length, x0 = x;
    for (const technique of Object.keys(h.states)) {
      strands.push({ host, technique, x: x + pitch / 2 });
      x += pitch;
    }
    bands.push({ x0, x1: x, first, last: strands.length - 1 });
    x += gap;
  });
  return { width, height: data.times.length * rowH, pitch, rowH, strands, bands, left };
}

/** A steady pseudo-random number in 0..1 for a place in the cloth. */
export function grain(a: number, b: number): number {
  let h = (a * 374761393 + b * 668265263) | 0;
  h = Math.imul(h ^ (h >>> 13), 1274126177);
  return ((h ^ (h >>> 16)) >>> 0) / 4294967296;
}

/** Thread width from traffic: logarithmic, because one backup outweighs a day of lookups. */
export function thickness(bytes: number, pitch: number): number {
  const share = Math.min(1, Math.log10(1 + bytes) / 7);
  return Math.max(1, pitch * (0.13 + 0.42 * share));
}

type Loosened = Set<string>;

export function paint(ctx: CanvasRenderingContext2D, data: ClothData, l: Layout, dye: Dyes, loosen: Loosened = new Set()): void {
  ctx.clearRect(0, 0, l.width, l.height);
  const pick = 4.5; // height of one weft thread, the same at every zoom, so the weave always reads as cloth
  l.strands.forEach((s, i) => {
    const h = data.hosts[s.host];
    const loose = loosen.has(`${h.name}/${s.technique}`);
    const states = h.states[s.technique];
    const x0 = s.x - l.pitch / 2;
    let start = 0;
    for (let r = 1; r <= states.length; r++) {
      if (r < states.length && states[r] === states[start]) continue;
      const letter = states[start] as Letter;
      const y0 = start * l.rowH, y1 = r * l.rowH;
      const state = loose && letter === "p" ? "s" : letter;
      if (state !== "d") warp(ctx, data, l, s, i, start, r, state, dye);
      if (state === "p") tight(ctx, x0, y0, y1, l.pitch, pick, i, dye);
      if (state === "s") slack(ctx, x0, y0, y1, l.pitch, pick, i, dye);
      if (state === "b") torn(ctx, s.x, x0, y0, y1, l.pitch, i, dye);
      if (state === "d") hole(ctx, s.x, x0, y0, y1, l.pitch, i, dye);
      start = r;
    }
  });
}

function warp(ctx: CanvasRenderingContext2D, data: ClothData, l: Layout, s: Strand, i: number, from: number, to: number, state: Letter, dye: Dyes) {
  if (state === "b") return; // broken threads are drawn by torn()
  const volume = data.hosts[s.host].volume;
  ctx.fillStyle = dye.thread;
  ctx.globalAlpha = state === "u" ? 0.5 : 0.85;
  ctx.beginPath();
  let w = thickness(volume[from], l.pitch) / 2;
  ctx.moveTo(s.x - w, from * l.rowH);
  for (let r = from; r < to; r++) ctx.lineTo(s.x - (w = thickness(volume[r], l.pitch) / 2), (r + 0.5) * l.rowH);
  ctx.lineTo(s.x - w, to * l.rowH);
  ctx.lineTo(s.x + w, to * l.rowH);
  for (let r = to - 1; r >= from; r--) ctx.lineTo(s.x + thickness(volume[r], l.pitch) / 2, (r + 0.5) * l.rowH);
  ctx.lineTo(s.x + thickness(volume[from], l.pitch) / 2, from * l.rowH);
  ctx.fill();
  ctx.globalAlpha = 1;
  void i;
}

/** Plain weave: every weft thread fills its row; it passes over the warp and under it in turn. */
function tight(ctx: CanvasRenderingContext2D, x0: number, y0: number, y1: number, pitch: number, pick: number, i: number, dye: Dyes) {
  for (let k = Math.floor(y0 / pick); k * pick < y1 - 0.1; k++) {
    const y = Math.max(y0, k * pick), h = Math.min((k + 1) * pick, y1) - y - 0.8;
    if (h <= 0) continue;
    const over = (k + i) % 2 === 0;
    ctx.fillStyle = dye.proven;
    ctx.globalAlpha = 0.78 + 0.22 * grain(k, 1);
    if (over) ctx.fillRect(x0, y, pitch + 0.5, h);
    else {
      const side = pitch * 0.24;
      ctx.fillRect(x0, y, side, h);
      ctx.fillRect(x0 + pitch - side, y, side + 0.5, h);
    }
  }
  ctx.globalAlpha = 1;
}

/** Loose weave: few weft threads, sagging, with the ground showing between them. */
function slack(ctx: CanvasRenderingContext2D, x0: number, y0: number, y1: number, pitch: number, pick: number, i: number, dye: Dyes) {
  ctx.strokeStyle = dye.stale;
  ctx.lineWidth = Math.max(1.3, pick * 0.42);
  const every = pick * 2.6;
  for (let k = Math.ceil(y0 / every); k * every < y1; k++) {
    const y = Math.min(k * every + 1, y1 - 1), sag = 1.2 + 2 * grain(k, i);
    ctx.beginPath();
    ctx.moveTo(x0, y);
    ctx.quadraticCurveTo(x0 + pitch / 2, y + sag, x0 + pitch, y);
    ctx.stroke();
  }
}

/** Torn: the warp has snapped. Frayed ends hang from both edges and the middle is empty but for stray fibres. */
function torn(ctx: CanvasRenderingContext2D, x: number, x0: number, y0: number, y1: number, pitch: number, i: number, dye: Dyes) {
  ctx.strokeStyle = dye.alert;
  ctx.lineWidth = 1.4;
  const reach = Math.min(16, Math.max(3, (y1 - y0) * 0.42));
  const fibres = Math.max(3, Math.min(6, Math.round(pitch / 5)));
  for (const [y, dir] of [[y0, 1], [y1, -1]]) {
    ctx.beginPath();
    for (let f = 0; f < fibres; f++) {
      const fx = x0 + (f + 0.5) * pitch / fibres, len = reach * (0.4 + 0.6 * grain(f + i * 9, y | 0));
      ctx.moveTo(fx, y);
      ctx.quadraticCurveTo(fx, y + dir * len * 0.6, fx + (grain(f, i) - 0.5) * pitch * 0.4, y + dir * len);
    }
    ctx.stroke();
  }
  ctx.beginPath();
  for (let y = y0 + reach + 6, k = 0; y < y1 - reach - 6; y += 13, k++) {
    const dx = (grain(k, i) - 0.5) * pitch * 0.5;
    ctx.moveTo(x + dx, y);
    ctx.lineTo(x + dx + (grain(i, k) - 0.5) * 5, y + 4);
  }
  ctx.stroke();
}

/** A hole: nothing is here at all. Only the cut ends at the rim show that there was cloth. */
function hole(ctx: CanvasRenderingContext2D, x: number, x0: number, y0: number, y1: number, pitch: number, i: number, dye: Dyes) {
  ctx.fillStyle = dye.shade;
  ctx.fillRect(x0, y0, pitch + 0.5, y1 - y0);
  ctx.strokeStyle = dye.ink;
  ctx.lineWidth = 1.6;
  ctx.beginPath();
  for (const [y, dir] of [[y0, 1], [y1, -1]]) {
    if (y0 === 0 && dir === 1) continue; // still open at the newest edge
    ctx.moveTo(x, y);
    ctx.lineTo(x + (grain(i, y | 0) - 0.5) * 6, y + dir * Math.min(5, (y1 - y0) / 3));
  }
  ctx.stroke();
}
