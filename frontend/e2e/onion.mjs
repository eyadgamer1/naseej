// Screenshots of Security Onion Console: node e2e/onion.mjs   (reads the address and password from ../.env)
// The browser accepts only the server whose public key was read over SSH-verified files, not any certificate.
import { chromium } from "@playwright/test";
import { createHash, X509Certificate } from "node:crypto";
import { connect } from "node:tls";
import { readFileSync } from "node:fs";
const env = Object.fromEntries(readFileSync("../.env", "utf8").split("\n").filter((l) => l.includes("=")).map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1).trim()]));
const host = new URL(env.NASEEJ_ES_URL).hostname, ca = readFileSync(env.NASEEJ_ES_CA);
const der = await new Promise((ok, bad) => { const s = connect({ host, port: 443, ca, servername: "" }, () => { ok(s.getPeerCertificate().raw); s.end(); }); s.on("error", bad); });
const pin = createHash("sha256").update(new X509Certificate(der).publicKey.export({ type: "spki", format: "der" })).digest("base64");
const b = await chromium.launch({ args: [`--ignore-certificate-errors-spki-list=${pin}`] });
const p = await b.newPage({ viewport: { width: 1440, height: 900 } });
await p.goto(`https://${host}/`, { waitUntil: "networkidle" });
await p.locator("input[type=text], input[type=email], input[name=identifier]").first().fill("admin@naseej.lab");
await p.locator("input[type=password]").first().fill(env.SO_WEB_PASSWORD);
await p.keyboard.press("Enter");
await p.waitForTimeout(9000);
for (const [name, path] of JSON.parse(process.argv[2] ?? '[["alerts","/#/alerts"]]')) {
  await p.goto(`https://${host}${path}`); await p.waitForTimeout(9000);
  await p.screenshot({ path: `../docs/img/onion/${name}.png` });
  console.log(name, p.url());
}
await b.close();
