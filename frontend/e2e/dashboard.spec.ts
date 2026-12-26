import { expect, test } from "@playwright/test";

test("the matrix filters devices, explains a check and restores keyboard focus", async ({ page }) => {
  await page.goto("/#/");
  const filter = page.getByRole("button", { name: /Not tested 5/ });
  await filter.click();
  await expect(page.locator(".matrix tbody tr")).toHaveCount(1);
  const check = page.getByRole("button", { name: /Network scan on inventory/ });
  await check.press("Enter");
  await expect(page.getByRole("complementary", { name: "Details" })).toContainText("Not tested");
  await page.keyboard.press("Escape");
  await expect(check).toBeFocused();
  await filter.click();
  await expect(page.locator(".matrix tbody tr")).toHaveCount(6);
});

test("on a phone the device picker and replay controls stay usable together", async ({ page }) => {
  await page.setViewportSize({ width: 360, height: 740 });
  await page.goto("/#/");
  await page.getByRole("button", { name: "Minimize replay" }).click();
  await page.getByRole("combobox", { name: "Device" }).selectOption("inventory");
  await page.getByRole("button", { name: /Network scan on inventory/ }).click();
  await expect(page.getByRole("heading", { name: "Network scan on inventory" })).toBeInViewport();
  await page.getByRole("button", { name: "Close details" }).click();
  await page.getByRole("button", { name: "Expand replay" }).click();
  await expect(page.getByRole("button", { name: "Next" })).toBeInViewport();
});

test("replay has searchable scenarios, no write actions and a working rule list", async ({ page }) => {
  const mutations: string[] = [];
  page.on("request", (r) => { if (r.method() !== "GET") mutations.push(r.url()); });
  await page.goto("/#/lab");
  const items = page.locator(".scenarios-list li");
  await expect(items).toHaveCount(8);
  const search = page.getByRole("searchbox", { name: "Search scenarios" });
  await search.fill("T1190");
  await expect(items).toHaveCount(1);
  await items.locator("summary").click();
  await expect(items).toContainText("web-01");
  await page.getByRole("button", { name: /Normal traffic/ }).click();
  await expect(items).toHaveCount(4);
  await expect(page.locator("button.run")).toHaveCount(0);
  await page.getByRole("link", { name: "Rules" }).first().click();
  await page.getByRole("link", { name: "Tuning" }).click();
  await expect(page.locator(".rule-activity tbody tr").first()).toBeVisible();
  await page.getByRole("searchbox", { name: "Search rules" }).fill("no-match-123");
  await expect(page.getByText("No matching rules.")).toBeVisible();
  expect(mutations).toEqual([]);
});

for (const kind of ["canary", "sim"]) {
  test(`a ${kind} stays busy from click to stream update without duplicate requests`, async ({ page }) => {
    // Only the browser sees these responses. The replay server never receives a POST.
    await page.route("**/api/cloth*", async (route) => {
      const r = await route.fetch();
      await route.fulfill({ json: { ...await r.json(), replay: false } });
    });
    let count = 0;
    let release!: () => void;
    const response = new Promise<void>((resolve) => { release = resolve; });
    await page.route("**/api/" + kind, async (route) => {
      count++;
      await response;
      const title = kind === "sim" ? "Running network scan" : "Testing network scan on inventory";
      await route.fulfill({ json: { id: "fixture", state: "running", kind, title, started: Date.now() / 1000, steps: [] } });
    });
    await page.goto(kind === "sim" ? "/#/lab" : "/#/at/inventory/T1046");
    const button = kind === "sim" ? page.getByRole("button", { name: "Run network scan" }) :
      page.getByRole("complementary", { name: "Details" }).getByRole("button", { name: /Test now|Testing now/ });
    await button.click();
    await expect.poll(() => count).toBe(1);
    await button.evaluate((b: HTMLButtonElement) => b.click());
    release();
    await expect(page.locator(".shuttle")).toBeVisible();
    await expect(button).toBeDisabled();
    expect(count).toBe(1);
  });
}
