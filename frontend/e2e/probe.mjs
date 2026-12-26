import { chromium } from "@playwright/test";
const [hash = "/", wait = "3000", base = "http://127.0.0.1:8701", out = "../data/shots/probe.png"] = process.argv.slice(2);
const b = await chromium.launch(); const p = await b.newPage({ viewport: { width: 1440, height: 900 } });
const t0 = Date.now();
p.on("response", async (r) => r.url().includes("/api/") && console.log(Date.now() - t0, r.status(), r.url().slice(base.length)));
p.on("requestfailed", (r) => console.log(Date.now() - t0, "FAILED", r.url().slice(base.length), r.failure()?.errorText));
p.on("pageerror", (e) => console.log("ERR", e.message));
await p.goto(`${base}/#${hash}`); await p.waitForTimeout(Number(wait));
console.log(await p.evaluate(() => location.hash)); await p.screenshot({ path: out }); await b.close();
