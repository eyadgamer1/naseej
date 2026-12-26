import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";

/** The test server holds one recording. These answers make its address look like the live side, so that the live-only
 * parts of the page can be tried without a lab. Real runs on Security Onion are checked by hand, not here. */
const asLive = async (page: Page, onion = true) => {
  await page.route(/:\d+\/api\/health/, async (route) => {
    const r = await route.fetch(), d = await r.json();
    d.mode = "live";
    for (const c of d.checks) { c.ok = c.id === "security-onion" ? onion : true; c.fix = c.ok ? null : "Start the Security Onion machine."; }
    await route.fulfill({ response: r, json: d });
  });
  await page.route(/:\d+\/api\/cloth/, async (route) => {
    const r = await route.fetch(), d = await r.json();
    d.replay = null;
    for (const c of d.cells) if (c.host === "web-01" && c.technique === "T1190") c.state = "stale";
    await route.fulfill({ response: r, json: d });
  });
};
test.afterEach(({ page }) => page.unrouteAll({ behavior: "ignoreErrors" }));

const STAGES = [["preparing", "Preparing Test"], ["sent", "Test Event Sent"], ["processing", "Sensor Processing"], ["received", "Alert Received"], ["confirmed", "Detection Confirmed"]];
const job = (states: string[], state = "running", result: unknown = null, detail = "") => ({
  id: "j1", kind: "canary", title: "Web injection on web-01", state, started: Date.now() / 1000 - 5, ended: state === "running" ? null : Date.now() / 1000,
  error: null, result, steps: [], stages: STAGES.map(([key, label], i) => ({ key, label, state: states[i], ts: states[i] === "done" ? Date.now() / 1000 - 5 + i : null, detail: states[i] === "failed" ? detail : "" })),
});

test("every page has the same navigation and one way back", async ({ page }) => {
  await page.goto("/#/");
  const nav = page.getByRole("navigation", { name: "Places" });
  await expect(nav.getByRole("link")).toHaveText(["Dashboard", "Validate", "Alerts", "Rules", "Attack Lab"]);
  for (const [name, title] of [["Validate", "Run a validation"], ["Rules", "Detection rules"], ["Dashboard", /./]] as const) {
    await nav.getByRole("link", { name }).click();
    await expect(page.getByRole("heading", { level: 1 }).first()).toHaveText(title);
    await expect(nav.getByRole("link", { name })).toHaveAttribute("aria-current", "page");
  }
});

test("the six demonstration buttons all do what they say", async ({ page }) => {
  const sent: string[] = [];
  await asLive(page);
  await page.route(/:\d+\/api\/canary/, (route) => { sent.push(route.request().postData()!); return route.fulfill({ status: 202, json: { id: "j1" } }); });
  const bar = page.getByRole("region", { name: "Demonstration" });
  const press = async (name: string) => { await page.goto("/#/"); await bar.getByRole("button", { name: new RegExp(name) }).click(); };
  await press("View Alerts"); await expect(page).toHaveURL(/#\/threads/);
  await press("View Detection Rules"); await expect(page.getByRole("heading", { name: "Detection rules" })).toBeVisible();
  await press("View Results"); await expect(page.getByRole("heading", { name: "Results", exact: true })).toBeInViewport();
  await press("Inspect Evidence"); await expect(page.getByRole("dialog", { name: "Why was this detected?" })).toContainText("The proof");
  await page.keyboard.press("Escape");
  await press("Reset Demo View"); await expect(page.getByText("The view is reset. No data was changed.")).toBeVisible();
  expect(sent).toEqual([]);
  await press("Run Validation");
  await expect(page).toHaveURL(/#\/validate\/web-01\/T1190$/);
  await expect.poll(() => sent.map((s) => JSON.parse(s))).toEqual([{ host: "web-01", technique: "T1190" }]);
});

test("a validation shows its five steps, then the real alert behind the result", async ({ page }) => {
  await asLive(page);
  const rules = await (await page.request.get("/api/rules")).json();
  const own = rules.find((r: any) => r.engine === "suricata" && r.technique?.id === "T1190" && r.last_alert), alert = own.last_alert;
  let now = job(["done", "done", "running", "waiting", "waiting"]);
  await page.route(/:\d+\/api\/jobs/, (route) => route.fulfill({ json: [now] }));
  await page.route(/:\d+\/api\/stream/, (route) => route.fulfill({ contentType: "text/event-stream", body: `data: ${JSON.stringify({ version: 1, jobs: [now] })}\n\n` }));
  await page.goto("/#/validate");
  const steps = page.getByRole("list", { name: "Steps of the check" }).getByRole("listitem");
  await expect(steps).toHaveCount(5);
  await expect(steps.nth(2)).toContainText("Sensor Processing");
  await expect(steps.nth(2)).toHaveClass("vf-running");
  await expect(page.getByRole("button", { name: "Run Validation" })).toBeDisabled();
  now = job(["done", "done", "done", "done", "done"], "done", { seen: true, latency: 12, events: [alert], host: "web-01", technique: "T1190", source: "security-onion" });
  await page.reload();
  const result = page.getByRole("region", { name: "Result", exact: true });
  await expect(result.getByRole("heading")).toHaveText("Detected in 12 seconds");
  for (const t of ["Source IP", "10.77.0.", "Suricata", "T1190", String(own.sid)]) await expect(result).toContainText(t);
  await result.getByRole("button", { name: /Why/ }).click();
  await expect(page.getByRole("dialog", { name: "Why was this detected?" })).toContainText(String(own.sid));
});

test("a failed validation says what went wrong and never claims a detection", async ({ page }) => {
  await asLive(page);
  const j = job(["done", "done", "failed", "skipped", "skipped"], "done", { seen: false, latency: null, events: [], host: "web-01", technique: "T1190" }, "No alert arrived within 90 seconds.");
  await page.route(/:\d+\/api\/jobs/, (route) => route.fulfill({ json: [j] }));
  await page.goto("/#/validate");
  const result = page.getByRole("region", { name: "Result", exact: true });
  await expect(result.getByRole("heading")).toHaveText("Not detected");
  await expect(result).toContainText("No alert arrived within 90 seconds.");
  await expect(page.getByText(/Detected in/)).toHaveCount(0);
});

test("the explanation shows the rule, its origin, the evidence and what is not a rule", async ({ page }) => {
  await page.goto("/#/rules");
  const rules = await (await page.request.get("/api/rules")).json();
  const own = rules.find((r: any) => r.engine === "suricata" && r.ours && r.last_alert);
  await page.goto(`/#/rules/${encodeURIComponent(own.key)}`);
  await expect(page.locator(".rule-card").filter({ hasText: String(own.sid) }).first()).toBeInViewport();
  const e = await (await page.request.get(`/api/explain/${encodeURIComponent(own.last_alert)}`)).json();
  await page.goto("/#/threads");
  await page.locator(".pulled").getByRole("button", { name: /Why/ }).first().click();
  const why = page.getByRole("dialog", { name: "Why was this detected?" });
  for (const h of ["What happened", "Why the rule fired", "The proof", "The rule", "Could it be a false positive?", "Filters and grouping", "Technical evidence"])
    await expect(why.getByRole("heading", { name: h, exact: true })).toHaveCount(1);
  await expect(why).toContainText("Recorded evidence");
  expect(e.rule.text).toContain(`sid:${own.sid}`); // the original text, not one that we wrote
  const { violations } = await new AxeBuilder({ page }).analyze();
  expect(violations.map((v) => `${v.id}: ${v.nodes[0].target}`)).toEqual([]);
  await page.keyboard.press("Escape");
  await expect(why).toHaveCount(0);
});

test("a disconnected Security Onion is shown, and recorded evidence appears only when asked for", async ({ page }) => {
  await asLive(page, false);
  const recorded: string[] = [];
  page.on("request", (r) => { if (r.url().includes("/recorded/")) recorded.push(r.url()); });
  await page.goto("/#/");
  await expect(page.getByRole("alert").filter({ hasText: "Security Onion is disconnected." })).toBeVisible();
  await expect(page.getByRole("button", { name: /Run Validation/ })).toBeDisabled();
  await page.waitForTimeout(1500);
  expect(recorded).toEqual([]);
  await page.getByRole("button", { name: "Look at recorded evidence" }).click();
  await expect(page.locator(".cn-pill")).toContainText("Recorded evidence");
  await expect.poll(() => recorded.length).toBeGreaterThan(0);
  await page.goto("/#/validate");
  await expect(page.getByText("You are looking at recorded results. Nothing can be run here.")).toBeVisible();
  await page.getByRole("button", { name: "Back to live" }).click();
  await expect(page.locator(".cn-pill")).toContainText("Live");
});

test("Presentation Mode runs from the keyboard and leaves nothing behind", async ({ page }) => {
  await page.goto("/#/");
  await page.getByRole("button", { name: "Presentation Mode" }).click();
  await expect(page.getByRole("navigation", { name: "Places" })).toHaveCount(0);
  const dots = page.getByRole("navigation", { name: "Presentation" }).locator(".present-dots button");
  const n = await dots.count();
  for (let i = 0; i < n; i++) {
    await expect(dots.nth(i)).toHaveAttribute("aria-current", "step");
    await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
    if (i < n - 1) await page.keyboard.press("ArrowRight");
  }
  await page.getByRole("button", { name: "Exit" }).click();
  await expect(page.getByRole("navigation", { name: "Places" })).toBeVisible();
});

test("the new pages fit a phone and pass the accessibility checks", async ({ page }) => {
  for (const [w, h] of [[360, 740], [1440, 900]]) {
    await page.setViewportSize({ width: w, height: h });
    for (const hash of ["/", "/validate", "/validate/results", "/rules", "/threads", "/present"]) {
      await page.goto(`/#${hash}`);
      await page.reload();
      await page.getByRole("heading").first().waitFor();
      await page.waitForTimeout(700);
      expect.soft(await page.evaluate(() => document.documentElement.scrollWidth - innerWidth), `${hash} at ${w}`).toBeLessThanOrEqual(0);
      const { violations } = await new AxeBuilder({ page }).analyze();
      expect.soft(violations.map((v) => `${v.id}: ${v.nodes[0].target}`), `${hash} at ${w}`).toEqual([]);
    }
  }
});
