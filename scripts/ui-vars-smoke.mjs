// Browser automation of the configured Variables screens (B-912) against a REAL
// @appport/resolver.
//
//   RESOLVER_BIN=/path/to/resolver node scripts/ui-vars-smoke.mjs <edge-binary> [screenshot-dir]
//
// Starts Resolver (init + serve), creates references and keys through Resolver's own API,
// starts Edge with [resolver], logs in with a one-time link and drives Applications,
// References and Grants. Every network response the browser receives is recorded and
// checked: no sentinel value or key may appear. Fails on console errors except the
// expected 403s listed below.
import { createRequire } from "node:module";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const { chromium } = createRequire(import.meta.url)("playwright");
const bin = path.resolve(process.argv[2] || "target/debug/edge");
const shots = process.argv[3] ? path.resolve(process.argv[3]) : null;
if (shots) fs.mkdirSync(shots, { recursive: true });
const resolverBin = process.env.RESOLVER_BIN || "resolver";
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "edge-ui-vars-"));
const freePort = () => new Promise((res) => { const s = net.createServer().listen(0, "127.0.0.1", () => { const p = s.address().port; s.close(() => res(p)); }); });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const assert = (c, m) => { if (!c) throw new Error(m); };

// ---- Resolver ----
const rPort = await freePort();
const init = execFileSync(resolverBin, ["init", "--dir", `${dir}/rdata`, "--tenant", "ui-test"], { encoding: "utf8", env: { ...process.env, RESOLVER_LOG_LEVEL: "off" } });
const adminKey = init.split(/\s+/).find((w) => w.startsWith("app_"));
const resolver = spawn(resolverBin, ["serve", "--dir", `${dir}/rdata`, "--port", String(rPort), "--host", "127.0.0.1"], { stdio: "ignore", env: { ...process.env, RESOLVER_ENV: "development", RESOLVER_LOG_LEVEL: "warn" } });
const rurl = `http://127.0.0.1:${rPort}`;
for (let i = 0; ; i++) { try { if ((await fetch(`${rurl}/_resolver/health`)).ok) break; } catch {} if (i > 150) throw new Error("resolver did not start"); await sleep(100); }
async function rcall(key, capability, input) {
  const r = await fetch(`${rurl}/appport`, { method: "POST", headers: { authorization: `Bearer ${key}`, "content-type": "application/json" },
    body: JSON.stringify({ protocol: "appport/1", type: "request", requestId: "ui", capability: { name: capability, version: 1 }, input }) });
  const v = await r.json(); if (!v.ok) throw new Error(`${capability}: ${JSON.stringify(v.error)}`); return v.output;
}
const S_DB = `postgres://svc:UiPw-${process.pid}@db/app`, S_KEY = `sk-UI-SENTINEL-${process.pid}`, S_NEW = `sk-UI-ROTATED-${process.pid}`;
await rcall(adminKey, "resolver.put", { ref: "ref://prod/database/url", kind: "value", binding: { value: S_DB }, expectedRevision: 0 });
await rcall(adminKey, "resolver.put", { ref: "ref://prod/ai/api-key", kind: "secret", secret: S_KEY, expectedRevision: 0 });
await rcall(adminKey, "resolver.put", { ref: "ref://dev/database/url", kind: "value", binding: { value: "postgres://dev/app" }, expectedRevision: 0 });
const mkKey = async (name, grants) => { const k = await rcall(adminKey, "resolver.keys.create", { name }); for (const [actions, pattern] of grants) await rcall(adminKey, "resolver.grant", { subject: k.principal, actions, pattern }); return k.secret; };
const edgeKey = await mkKey("edge", [[["read", "write"], "ref://dev/*"], [["read", "write"], "ref://prod/*"]]);
const appKey = await mkKey("shop-prod", [[["read", "reveal"], "ref://prod/*"]]);

// ---- Edge ----
const [httpPort, httpsPort, uiPort] = await Promise.all([freePort(), freePort(), freePort()]);
fs.writeFileSync(`${dir}/edge.key`, edgeKey, { mode: 0o600 });
const config = `${dir}/edge.toml`;
fs.writeFileSync(config, `[server]\nhttp_port = ${httpPort}\nhttps_port = ${httpsPort}\nui_listen = "127.0.0.1:${uiPort}"\nbind = "127.0.0.1"\nstate_dir = "${dir}/state"\n\n[resolver]\nurl = "${rurl}"\napi_key_file = "${dir}/edge.key"\nenvironments = ["dev", "prod"]\n`);
const cli = (...a) => execFileSync(bin, ["--config", config, ...a], { encoding: "utf8" });
const edge = spawn(bin, ["--config", config, "run"], { stdio: ["ignore", "ignore", "pipe"] });
let edgeLog = ""; edge.stderr.on("data", (d) => (edgeLog += d));
for (let i = 0; ; i++) { try { cli("status"); break; } catch { if (i > 100) throw new Error("edge did not start\n" + edgeLog); await sleep(50); } }

const browser = await chromium.launch();
const errors = [], bodies = [];
let step = "start";
// Expected HTTP errors per step (Chromium logs them as console errors):
// Edge's key is deliberately not a Resolver admin; a value instead of a ref is refused with 400.
const EXPECTED = { "grants": "403", "variables: a value instead of a reference is refused": "400" };
try {
  const page = await (await browser.newContext({ viewport: { width: 1280, height: 860 } })).newPage();
  page.on("console", (m) => { if (m.type() === "error" && !(EXPECTED[step] && m.text().includes(`status of ${EXPECTED[step]}`))) errors.push(`${step}: ${m.text()}`); });
  page.on("pageerror", (e) => errors.push(`${step}: ${e.message}`));
  page.on("response", async (r) => { try { bodies.push(await r.text()); } catch {} });
  const shot = async (n) => shots && page.screenshot({ path: path.join(shots, n + ".png"), fullPage: true });

  step = "login";
  await page.goto(cli("ui").match(/http:\/\/\S+/)[0]);
  await page.waitForSelector("h1:has-text('Overview')");

  step = "variables: empty, connected";
  await page.click("nav a[data-screen=vars]");
  await page.waitForSelector("text=connected");
  await page.waitForSelector("text=No application variables yet");

  step = "variables: add via form";
  for (const [env, name, ref] of [["prod", "DATABASE_URL", "ref://prod/database/url"], ["prod", "OPENAI_API_KEY", "ref://prod/ai/api-key"], ["dev", "DATABASE_URL", "ref://dev/database/url"]]) {
    await page.click("button:has-text('Add variable')");
    await page.fill("dialog input[name=app]", "shop");
    await page.selectOption("dialog select[name=env]", env);
    await page.fill("dialog input[name=name]", name);
    await page.fill("dialog input[name=ref]", ref);
    await page.click("dialog button.primary");
    await page.waitForSelector("dialog", { state: "detached" });
  }
  await page.waitForSelector("td:has-text('ref://prod/ai/api-key')");
  assert((await page.textContent("main")).includes("secret r1"), "secret shown as kind + revision only");
  const list = cli("vars", "list");
  assert(list.includes("OPENAI_API_KEY") && list.includes("ref://dev/database/url"), "CLI sees UI changes:\n" + list);
  await shot("vars-01-applications");

  step = "variables: a value instead of a reference is refused";
  await page.click("button:has-text('Add variable')");
  await page.fill("dialog input[name=app]", "shop");
  await page.fill("dialog input[name=name]", "LEAK");
  await page.fill("dialog input[name=ref]", S_DB);
  await page.click("dialog button.primary");
  await page.waitForSelector("dialog .notice.bad");
  assert(!(await page.textContent("dialog")).includes(S_DB.slice(10)), "rejected input is not echoed");
  await page.click("dialog button:has-text('Cancel')");

  step = "variables: CLI change appears in UI";
  cli("vars", "unset", "DATABASE_URL", "--app", "shop", "--env", "dev");
  await page.reload();
  await page.waitForSelector("text=Mappings live in Resolver");
  const devCell = await page.locator("tr:has-text('DATABASE_URL') td").nth(1).textContent();
  assert(devCell.includes("unset"), "dev mapping removed via CLI is shown as unset: " + devCell);

  step = "variables: mapping history and rollback";
  await page.click("button:has-text('prod history')");
  await page.waitForSelector("dialog >> text=mapping history");
  page.once("dialog", (d) => d.accept());
  await page.locator("dialog tr:has-text('r1') button:has-text('Roll back')").click();
  await page.waitForSelector("dialog", { state: "detached" });
  await page.waitForTimeout(500);
  assert(!(await page.textContent("main")).includes("ref://prod/ai/api-key"), "rolled back to revision 1 (DATABASE_URL only)");
  assert(cli("vars", "history", "--app", "shop", "--env", "prod").includes("rollback"), "rollback recorded by Resolver");

  step = "variables: test an application key";
  await page.click("button:has-text('Test an app key')");
  await page.selectOption("dialog select", "prod");
  await page.fill("dialog input[type=password]", appKey);
  await page.click("dialog button:has-text('Test')");
  await page.waitForSelector("dialog td .pill:has-text('ok')");
  assert((await page.inputValue("dialog input[type=password]")) === "", "key field cleared after use");
  await page.click("dialog button:has-text('Close')");

  step = "references: rotate a secret";
  await page.click("a:has-text('References')");
  await page.waitForSelector("td:has-text('ref://prod/ai/api-key')");
  await page.locator("tr:has-text('ref://prod/ai/api-key') button:has-text('Rotate')").click();
  await page.fill("dialog input[type=password]", S_NEW);
  await page.click("dialog button:has-text('Rotate secret')");
  await page.waitForSelector("dialog >> text=Stored as revision 2");
  assert((await rcall(appKey, "resolver.resolve", { ref: "ref://prod/ai/api-key", reveal: true })).secret === S_NEW, "Resolver holds the rotated secret");
  await page.click("dialog button:has-text('Close')");
  assert((await page.textContent("main")).includes("variables mapping"), "mapping refs offer no 'Set target'");
  await shot("vars-02-references");

  step = "grants";
  await page.click("a:has-text('Grants')");
  await page.waitForSelector(".notice.bad >> text=not allowed to admin");
  await shot("vars-03-grants-forbidden");
  step = "done";

  const all = bodies.join("\n");
  for (const [name, s] of [["password URL", S_DB], ["secret", S_KEY], ["rotated secret", S_NEW], ["edge key", edgeKey], ["app key", appKey], ["admin key", adminKey]]) {
    assert(!all.includes(s), `${name} appeared in a response to the browser`);
    assert(!edgeLog.includes(s), `${name} appeared in the server log`);
  }
  assert(errors.length === 0, "console errors:\n" + errors.join("\n"));
  console.log(`Variables UI test passed (${bodies.length} responses checked for leaks${shots ? "; screenshots in " + shots : ""})`);
} catch (e) {
  console.error(`FAILED at step "${step}": ${e.message}`);
  if (errors.length) console.error("console errors:\n" + errors.join("\n"));
  console.error("--- edge log (tail) ---\n" + edgeLog.split("\n").slice(-25).join("\n"));
  process.exitCode = 1;
} finally {
  await browser.close();
  edge.kill("SIGTERM");
  resolver.kill("SIGTERM");
}
