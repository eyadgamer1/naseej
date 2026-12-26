// Frame rate of the cloth with 20 hosts and 24 hours of 5-minute rows: node e2e/frames.mjs [base]
// The rows are the recorded ones, repeated under other host names; this measures drawing, not detection.
import { chromium } from "@playwright/test";
const base = process.argv[2] ?? "http://127.0.0.1:8702", HOSTS = 20;
const b = await chromium.launch({ channel: "msedge" });
const p = await b.newPage({ viewport: { width: 1920, height: 1080 } });
await p.route("**/api/cloth*", async (route) => {
  const u = new URL(route.request().url());
  u.searchParams.set("hours", "24");
  const r = await route.fetch({ url: u.href }), d = await r.json(), names = d.hosts.map((h) => h.name);
  const copy = (list, key) => Array.from({ length: HOSTS }, (_, i) => list.filter((x) => x[key] === names[i % names.length])
    .map((x) => ({ ...x, [key]: i < names.length ? x[key] : `host-${i + 1}` }))).flat();
  d.hosts = copy(d.hosts, "name"); d.cells = copy(d.cells, "host");
  await route.fulfill({ response: r, json: d });
});
await p.goto(`${base}/#/`);
await p.waitForSelector("[data-knot]");
await p.waitForTimeout(1500);
const measure = (work) => p.evaluate(async (work) => {
  const times = [];
  let on = true, last = performance.now();
  const tick = (t) => { times.push(t - last); last = t; if (on) requestAnimationFrame(tick); };
  requestAnimationFrame(tick);
  const wait = (ms) => new Promise((r) => setTimeout(r, ms)), end = performance.now() + 5000;
  for (let i = 0; performance.now() < end; i++) {
    if (work === "scroll") { scrollBy(0, i % 60 < 30 ? 12 : -12); await wait(8); }
    else { document.querySelector("[data-knot]")?.click(); await wait(600); dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" })); await wait(600); }
  }
  on = false;
  const t = times.slice(2).sort((a, b) => a - b), sum = t.reduce((a, b) => a + b, 0);
  return { work, fps: +(1000 * t.length / sum).toFixed(1), slowest_1_percent_ms: +t[Math.floor(t.length * 0.99)].toFixed(1), frames: t.length };
}, work);
const rows = await p.evaluate(async () => { const c = await (await fetch("/api/cloth")).json(); return { hosts: c.hosts.length, rows: c.times.length }; });
console.log(JSON.stringify({ ...rows, runs: [await measure("scroll"), await measure("pull and put back")] }));
await b.close();
