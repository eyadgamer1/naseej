import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";

const open = async (page: Page, hash = "/") => {
  await page.goto(`/#${hash}`);
  await page.waitForSelector("main h1, main h2, .thread h2");
  await page.waitForTimeout(500);
};
const press = async (page: Page, ...keys: string[]) => { for (const k of keys) await page.keyboard.press(k); };
/** The element with the focus must be visibly marked and lie inside the window. */
const focusIsVisible = (page: Page) => page.evaluate(() => {
  const e = document.activeElement as HTMLElement, s = getComputedStyle(e), r = e.getBoundingClientRect();
  return e !== document.body && (s.outlineStyle !== "none" || s.boxShadow !== "none") && r.bottom > 0 && r.top < innerHeight && r.width > 0;
});

test("the whole app works without a mouse", async ({ page }) => {
  await open(page);
  // Places
  for (const [key, hash] of [["2", "#/validate"], ["3", "#/threads"], ["4", "#/rules"], ["5", "#/lab"], ["1", "#/"]]) {
    await press(page, key);
    await expect.poll(() => new URL(page.url()).hash).toBe(hash);
  }
  // Shortcuts
  await press(page, "?");
  await expect(page.getByRole("dialog", { name: "Shortcuts" })).toBeVisible();
  await press(page, "Escape");
  await expect(page.getByRole("dialog", { name: "Shortcuts" })).toBeHidden();
  // Finder
  await press(page, "Control+k");
  await page.keyboard.type("web-01 injection");
  await press(page, "Enter");
  await expect(page).toHaveURL(/#\/at\/web-01\/T1190/);
  await expect(page.getByRole("complementary", { name: "Details" })).toContainText("Web injection on web-01");
  await press(page, "Escape");
  await expect.poll(() => new URL(page.url()).hash).toBe("#/");
  await expect(page.getByRole("complementary", { name: "Details" })).toBeHidden(); // a person cannot press Tab before it is closed
  // A cell of the status table, by Tab and Enter
  const inMatrix = () => page.evaluate(() => !!document.activeElement?.matches("table.matrix button"));
  for (let i = 0; i < 60; i++) { await press(page, "Tab"); if (await inMatrix()) break; }
  expect(await inMatrix()).toBe(true);
  expect(await focusIsVisible(page)).toBe(true);
  await press(page, "Enter");
  await expect(page).toHaveURL(/#\/at\/[^/]+\/T/);
  await expect(page.getByRole("complementary", { name: "Details" }).locator("h2")).toContainText(" on ");
  expect(await focusIsVisible(page)).toBe(true);
  await press(page, "Escape");
  await expect.poll(() => new URL(page.url()).hash).toBe("#/");
  await expect(page.getByRole("complementary", { name: "Details" })).toBeHidden();
  // Over to the cloth
  await page.getByRole("button", { name: "Cloth", exact: true }).press("Enter");
  await expect.poll(() => new URL(page.url()).hash).toBe("#/cloth");
  await expect(page.locator(".heddle").first()).toHaveAttribute("tabindex", "0");
  // Along the top of the cloth, by Tab and arrow keys only
  const inToolbar = () => page.evaluate(() => !!document.activeElement?.closest("[role=toolbar]"));
  for (let i = 0; i < 30 && !(await inToolbar()); i++) await press(page, "Tab");
  expect(await inToolbar()).toBe(true);
  expect(await focusIsVisible(page)).toBe(true);
  await press(page, "ArrowRight", "ArrowRight");
  await expect(page).toHaveURL(/#\/cloth\/at\//);
  const second = page.url();
  await press(page, "ArrowLeft");
  expect(page.url()).not.toBe(second);
  // On to a knot; pull it; put the cloth back
  const onKnot = () => page.evaluate(() => (document.activeElement as HTMLElement)?.dataset.knot ?? "");
  for (let i = 0; i < 12 && !(await onKnot()); i++) await press(page, "Tab");
  const knot = await onKnot();
  expect(knot).not.toBe("");
  expect(await focusIsVisible(page)).toBe(true);
  await press(page, "Enter");
  await expect(page).toHaveURL(new RegExp(`#/cloth/thread/${knot}`));
  await expect(page.locator(".thread h2").first()).toBeVisible();
  await press(page, "Escape");
  await expect.poll(onKnot).toBe(knot);
  expect(new URL(page.url()).hash).toBe("#/cloth");
});

test("the status page answers in plain words", async ({ page }) => {
  await open(page);
  await expect(page.locator("main h1")).toBeVisible();
  await expect(page.locator(".next-step")).toHaveCount(1);
  await expect(page.locator("button.next-step")).toBeVisible();
  await expect(page.locator("table.matrix tbody tr")).toHaveCount(6);
  const attacks = /Network scan|Password guessing|Web injection|Beaconing|DNS tunnel|Tool download|Admin share|Data theft/;
  await expect(page.locator("table.matrix thead th").filter({ hasText: attacks })).toHaveCount(8);
  const cells = page.locator("table.matrix tbody td button");
  await expect(cells.first()).toBeVisible();
  for (const word of await cells.allInnerTexts()) expect(word.trim()).toMatch(/^(Protected|Test again|Not tested|Missed|Sensor off)$/);
  await open(page, "/cloth");
  await expect(page.locator(".legend")).toBeVisible();
  const knot = await page.locator("[data-knot]").first().getAttribute("data-knot");
  await open(page, `/cloth/thread/${knot}`);
  await expect(page.locator(".legend")).toBeVisible();
  for (const hash of ["/", "/threads", "/tuning", "/lab"]) {
    await open(page, hash);
    await expect(page.locator("main .intro").first(), hash).toBeVisible();
    await expect(page.locator("main .intro").first(), hash).toHaveText(/\S/);
    expect(await page.evaluate(() => {
      const intro = document.querySelector("main .intro")!, h1 = document.querySelector("main h1")!;
      return !!(intro.compareDocumentPosition(h1) & Node.DOCUMENT_POSITION_FOLLOWING);
    }), hash).toBe(true);
  }
});

for (const theme of ["day", "night"])
  test(`no serious accessibility errors by ${theme}`, async ({ page }) => {
    test.setTimeout(120_000);
    await page.addInitScript((t) => { localStorage.theme = t; }, theme);
    await open(page, "/cloth");
    const knot = await page.locator("[data-knot]").first().getAttribute("data-knot");
    const found: string[] = [];
    for (const hash of ["/", "/at/web-01/T1190", "/cloth", `/cloth/thread/${knot}`, "/threads", `/threads/${knot}`, "/tuning", "/lab"])
      for (const width of [1440, 390]) {
        await page.setViewportSize({ width, height: 900 });
        await open(page, hash);
        const { violations } = await new AxeBuilder({ page }).analyze();
        found.push(...violations.filter((v) => v.impact === "serious" || v.impact === "critical")
          .map((v) => `${hash} at ${width}: ${v.id} ${v.nodes[0].target} ${v.nodes[0].failureSummary}`));
      }
    expect(found).toEqual([]);
  });

test("reduced motion opens a thread at once", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await open(page, "/cloth");
  await page.locator("[data-knot]").first().click();
  await page.waitForSelector(".thread h2");
  const moving = await page.evaluate(() => document.getAnimations().filter((a) => Number(a.effect?.getComputedTiming().duration) > 1).length);
  expect(moving).toBe(0);
});

test("hostile text from the network stays text", async ({ page }) => {
  const evil = `<img src=x onerror="document.title='owned'"><script>document.title='owned'</script>\u202e`;
  await page.route("**/api/cloth*", async (route) => {
    const r = await route.fetch(), d = await r.json();
    for (const k of d.knots) { k.title = evil; k.actor_name = evil; }
    await route.fulfill({ response: r, json: d });
  });
  await page.route("**/api/threads*", async (route) => {
    const r = await route.fetch(), d = await r.json();
    for (const t of d) t.title = evil;
    await route.fulfill({ response: r, json: d });
  });
  await page.route("**/api/events*", async (route) => {
    const r = await route.fetch(), d = await r.json();
    for (const e of d) { e.name = evil; e.raw = { host: { name: evil }, user_agent: evil, uri: `/${evil}` }; }
    await route.fulfill({ response: r, json: d });
  });
  await open(page, "/threads");
  await expect(page.locator("main")).toContainText("<img src=x onerror=");
  await page.locator(".spool li button").first().click();
  await page.locator(".pulled .line button").first().click();
  const raw = page.getByRole("dialog", { name: "Raw records" });
  await raw.locator("summary").first().waitFor();
  await raw.locator("details").evaluateAll((all) => all.forEach((d) => ((d as HTMLDetailsElement).open = true)));
  await expect(raw).toContainText("user_agent");
  await expect(raw).toContainText("<img src=x");
  expect(await raw.locator("img, script").count()).toBe(0);
  await press(page, "Escape");
  expect(await page.locator("main img, main script").count()).toBe(0);
  await press(page, "Control+k");
  await page.keyboard.type("onerror");
  await expect(page.getByRole("dialog").getByRole("option").first()).toContainText("<img src=x");
  expect(await page.title()).not.toBe("owned");
});

test("the replay says that it is a replay and names its source", async ({ page }) => {
  await open(page);
  await expect(page.getByText("Replay of recorded runs")).toBeVisible();
  const { source } = await (await page.request.get("/api/cloth")).json();
  await expect(page.locator(".source")).toHaveText(source === "security-onion" ? "Data from Security Onion" : "Data from the dev pipeline, not Security Onion");
});

test("no page scrolls sideways on a phone", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 });
  for (const hash of ["/", "/at/web-01/T1190", "/cloth", "/threads", "/tuning", "/lab"]) {
    await open(page, hash);
    expect(await page.evaluate(() => document.documentElement.scrollWidth), hash).toBeLessThanOrEqual(390);
  }
});

for (const [device, width, height] of [["a desk", 1440, 900], ["a phone", 390, 844]] as const)
  test(`the guided replay runs from start to end on ${device}`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    await page.goto("/#/");
    await expect(page.locator(".guide")).toContainText("Step 1 of");
    await expect(page.locator("main h1")).toContainText("checks are protected");
    const steps = Number((await page.locator(".guide").innerText()).match(/of (\d+)\./)![1]);
    for (let i = 2; i <= steps; i++) {
      await page.getByRole("button", { name: "Next" }).click({ timeout: 4000 });
      await expect(page.locator(".guide")).toContainText(`Step ${i} of`);
      if (i === 2) await expect(page.locator("main h1")).toContainText("is off");
      if (i === 6) await expect(page.locator(".held")).toHaveText(/^Held \d+ of \d+$/);
      if (i === 6) await expect(page.locator(".held")).toBeInViewport();
      if (i === 5) await expect(page.locator(".thread h2")).toBeVisible();
      if (i < steps) await expect(page.getByRole("button", { name: "Next" })).toBeFocused();
    }
    await expect(page.locator("main h1")).toContainText("Mute a rule");
  });
