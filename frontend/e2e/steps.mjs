// Screenshots of the guided replay for the report: node e2e/steps.mjs <folder> [base]
import { chromium } from "@playwright/test";
import { mkdirSync } from "node:fs";
const [out, base = "http://127.0.0.1:8702"] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const NAMES = ["cloth", "sensor-stopped", "sensor-back", "proven-again", "thread", "thread-frayed", "tuning"];
const b = await chromium.launch();
for (const [w, h, theme] of [[1440, 900, "day"], [1440, 900, "night"], [1920, 1080, "day"], [1920, 1080, "night"], [390, 844, "day"], [390, 844, "night"]]) {
  const p = await b.newPage({ viewport: { width: w, height: h } });
  p.on("pageerror", (e) => console.log(w, theme, "PAGE ERROR", e.message));
  await p.addInitScript((t) => { localStorage.theme = t; }, theme);
  await p.goto(`${base}/#/`);
  for (const [i, name] of NAMES.entries()) {
    if (i) await p.getByRole("button", { name: "Next" }).first().click().catch(() => console.log("no next", name));
    await p.waitForTimeout(1800);
    await p.screenshot({ path: `${out}/${name}-${w}-${theme}.png` });
  }
  await p.close();
}
await b.close();
