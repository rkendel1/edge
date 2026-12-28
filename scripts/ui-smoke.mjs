// Browser smoke test for the management UI (real binary, real Chromium).
//
//   node scripts/ui-smoke.mjs <path-to-edge-binary> [screenshot-dir]
//
// Starts edge with a temp config and a local upstream, logs in with a one-time link
// from `edge ui`, then drives every screen: adds, edits, disables a route through the
// UI and verifies each change with the CLI (and vice versa). Fails on any browser
// console error (which includes Content-Security-Policy violations).
import { createRequire } from "node:module";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";

// require() honours NODE_PATH, so a globally installed Playwright works too.
const { chromium } = createRequire(import.meta.url)("playwright");

const bin = path.resolve(process.argv[2] || "target/debug/edge");
const shots = process.argv[3] ? path.resolve(process.argv[3]) : null;
if (shots) fs.mkdirSync(shots, { recursive: true });
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "edge-ui-smoke-"));
const freePort = () => new Promise((res) => { const s = net.createServer().listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => res(p)); }); });
const [httpPort, httpsPort, uiPort, upPort] = await Promise.all([freePort(), freePort(), freePort(), freePort()]);
const upstream = http.createServer((req, res) => res.end("hello from upstream")).listen(upPort, "127.0.0.1");
fs.mkdirSync(path.join(dir, "www"));
fs.writeFileSync(path.join(dir, "www", "index.html"), "<h1>static</h1>");
const config = path.join(dir, "edge.toml");
fs.writeFileSync(config, `[server]\nhttp_port = ${httpPort}\nhttps_port = ${httpsPort}\nui_listen = "127.0.0.1:${uiPort}"\nbind = "127.0.0.1"\nstate_dir = "${dir}/state"\nhealth_interval_secs = 1\n# Unreachable CA: exercises certificate failure diagnostics.\nacme_directory = "https://127.0.0.1:9/dir"\n`);
const cli = (...args) => execFileSync(bin, ["--config", config, ...args], { encoding: "utf8" });
const server = spawn(bin, ["--config", config, "run"], { stdio: ["ignore", "ignore", "pipe"] });
let serverLog = "";
server.stderr.on("data", (d) => (serverLog += d));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
for (let i = 0; ; i++) { try { cli("status"); break; } catch { if (i > 100) throw new Error("edge did not start\n" + serverLog); await sleep(50); } }

const fail = (msg) => { throw new Error(msg); };
const assert = (cond, msg) => cond || fail(msg);
const browser = await chromium.launch();
const errors = [];
let step = "start";
try {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  const page = await ctx.newPage();
  page.on("console", (m) => {
    // The validation step provokes a 400 on purpose; Chromium reports that as a console error.
    if (m.type() === "error" && !(step.startsWith("validation") && m.text().includes("status of 400"))) errors.push(`${step}: ${m.text()}`);
  });
  page.on("pageerror", (e) => errors.push(`${step}: ${e.message}`));
  const shot = async (name) => shots && (await page.screenshot({ path: path.join(shots, name + ".png"), fullPage: true }));

  step = "login page without session";
  await page.goto(`http://127.0.0.1:${uiPort}/`);
  await page.waitForSelector("text=Sign in to edge");
  await shot("01-login");

  step = "login via one-time link";
  const link = cli("ui").match(/http:\/\/\S+/)[0];
  await page.goto(link);
  await page.waitForSelector("h1:has-text('Overview')");
  await page.waitForSelector(".card .value");
  assert((await page.textContent("main")).includes("edge 0."), "overview shows version");

  step = "add route through the form";
  await page.click("nav a[data-screen=routes]");
  await page.waitForSelector("text=No routes yet");
  await page.click("button:has-text('Add route')");
  await page.fill("dialog input[name=name]", "web");
  await page.fill("dialog input[name=targets]", String(upPort));
  await page.fill("dialog input[name=domains]", "web.example.com");
  await page.uncheck("dialog label:has-text('Automatic HTTPS') input");
  await page.click("dialog button.primary");
  await page.waitForSelector("td:has-text('web')");
  assert(cli("route", "list").includes(`http://web.example.com`), "CLI sees route added in UI");
  const body = await new Promise((res) => http.get({ host: "127.0.0.1", port: httpPort, path: "/", headers: { host: "web.example.com" } }, (r) => { let b = ""; r.on("data", (d) => (b += d)); r.on("end", () => res(b)); }).on("error", () => res("")));
  assert(body === "hello from upstream", "route serves traffic, got: " + body);
  await page.waitForSelector("text=healthy", { timeout: 5000 });
  await shot("02-routes");

  step = "validation error is shown, nothing saved";
  await page.click("button:has-text('Add route')");
  await page.fill("dialog input[name=name]", "Bad Name");
  await page.fill("dialog input[name=targets]", "3000");
  await page.evaluate(() => document.querySelector("dialog input[name=name]").removeAttribute("pattern"));
  await page.click("dialog button.primary");
  await page.waitForSelector("dialog .notice.bad");
  assert((await page.textContent("dialog .notice.bad")).includes("invalid name"), "validation message");
  await page.click("dialog button:has-text('Cancel')");

  step = "edit route in UI";
  await page.click("tr:has-text('web') button:has-text('Edit')");
  await page.fill("dialog input[name=targets]", `${upPort}, 127.0.0.1:${upPort}`);
  await page.click("dialog button.primary");
  await page.waitForSelector("tr:has-text('web') >> text=2 up", { timeout: 6000 }).catch(() => {});
  assert(JSON.parse(cli("route", "list", "--json"))[0].upstreams.length === 2, "CLI sees edit made in UI");

  step = "CLI change appears in UI";
  cli("expose", "site", path.join(dir, "www"), "--path", "/static", "--strip-path");
  await page.waitForSelector("td:has-text('site')", { timeout: 8000 });

  step = "connectivity test";
  await page.click("tr:has-text('web') button:has-text('Test')");
  await page.waitForSelector("text=Connectivity test: web");
  assert((await page.textContent("#test-result")).includes("returned 200"), "test result");

  step = "disable route";
  await page.click("tr:has-text('web') button:has-text('Disable')");
  await page.waitForSelector("tr:has-text('web') .pill:has-text('disabled')");
  assert(cli("route", "list").includes("disabled"), "CLI sees disabled route");

  step = "certificates: failure is diagnosed";
  cli("expose", "secure", String(upPort), "--domain", "secure.example.org");
  await page.click("nav a[data-screen=certs]");
  await page.waitForSelector("h1:has-text('Certificates')");
  await page.waitForSelector("td .pill:has-text('failed')", { timeout: 15000 });
  const certText = await page.textContent("main");
  assert(certText.includes("could not reach the ACME server"), "actionable hint shown");
  assert(!certText.includes("PRIVATE KEY"), "no key material");
  await shot("08-certificates-failure");

  step = "variables screen without Resolver";
  await page.click("nav a[data-screen=vars]");
  await page.waitForSelector("text=Resolver integration is not configured");
  assert((await page.textContent("main")).includes("Edge works fully without it"), "explains independence");

  step = "logs with filter";
  await page.click("nav a[data-screen=logs]");
  await page.waitForSelector(".log div");
  await page.selectOption("select[name=category]", "config");
  await page.waitForSelector(".log >> text=create route web");
  await shot("03-logs");

  step = "settings";
  await page.click("nav a[data-screen=settings]");
  await page.check("label:has-text('Access log') input");
  await page.click("button:has-text('Save settings')");
  await page.waitForSelector("text=Saved and applied");
  await page.waitForSelector("td:has-text('update settings')");
  assert(fs.readFileSync(config, "utf8").includes("access_log = true"), "settings persisted");
  assert((await page.textContent("main")).includes("update settings"), "audit trail shown");
  await shot("04-settings");

  step = "system";
  await page.click("nav a[data-screen=system]");
  await page.waitForSelector("text=Build and installation");
  assert((await page.textContent("main")).includes("In-UI upgrades need the systemd helper"), "explains missing upgrade helper");
  await shot("05-system");

  step = "mobile layout";
  await page.setViewportSize({ width: 390, height: 844 });
  await page.click("nav a[data-screen=routes]");
  await page.waitForSelector("td:has-text('web')");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
  assert(!overflow, "no horizontal page overflow on mobile");
  await shot("06-mobile-routes");

  step = "overview after changes";
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.click("nav a[data-screen=overview]");
  await page.waitForSelector("text=Recent events");
  await shot("07-overview");

  step = "logout";
  await page.click("#logout");
  await page.waitForSelector("text=Sign in to edge");

  assert(errors.length === 0, "browser console errors:\n" + errors.join("\n"));
  console.log("UI smoke test passed (" + (shots ? "screenshots in " + shots : "no screenshots") + ")");
} catch (e) {
  console.error(`FAILED at step "${step}": ${e.message}`);
  if (errors.length) console.error("console errors:\n" + errors.join("\n"));
  console.error("--- server log (tail) ---\n" + serverLog.split("\n").slice(-30).join("\n"));
  process.exitCode = 1;
} finally {
  await browser.close();
  server.kill("SIGTERM");
  upstream.close();
}
