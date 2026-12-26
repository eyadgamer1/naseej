// node e2e/shoot.mjs <folder> [hash] [name]: screenshots at the three sizes, day and night.
import { chromium } from "@playwright/test";
import { mkdirSync } from "node:fs";
const [out, hash = "/", name = "cloth", base = "http://127.0.0.1:8700"] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const b = await chromium.launch();
for (const theme of ["day", "night"])
  for (const [w, h] of [[1440, 900], [1920, 1080], [390, 844]]) {
    const p = await b.newPage({ viewport: { width: w, height: h } });
    p.on("console", (m) => m.type() === "error" && console.log(theme, w, m.text()));
    p.on("pageerror", (e) => console.log(theme, w, "PAGE ERROR", e.message));
    await p.addInitScript((t) => { localStorage.theme = t; }, theme);
    await p.goto(`${base}/#${hash}`);
    await p.waitForSelector("main h1, .thread h2");
    await p.waitForTimeout(900);
    await p.screenshot({ path: `${out}/${name}-${w}-${theme}.png` });
    await p.close();
  }
await b.close();
