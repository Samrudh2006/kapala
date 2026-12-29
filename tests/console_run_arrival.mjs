// The landing page's "Use now" must land on a scan, and the entry URL must run
// the engine rather than print a stored result.
//
// A static guard proves the href. This proves the run: a cold headless Chrome,
// no clicks, at the URL the link points to.
//
//   1. console.html?run=1&trace=examples/sample-trace.jsonl arrives with the
//      sample scanned - seven findings - and says the scan came from the link;
//   2. the same entry point with ?trace=examples/quiet-trace.jsonl arrives with
//      zero findings, so a canned result cannot pass this;
//   3. the landing page's own hero link, followed, reaches the first state.
//
// Every wait is on a value with a deadline, not a fixed sleep: a page that has
// not finished loading is slow, not broken, and the two must not be confused.
//
//   node tests/console_run_arrival.mjs
//
// Skips (exit 0, SKIP printed) without Chrome, like the other console checks.

import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CHROME = ["/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium"].find((p) => fs.existsSync(p));
if (!CHROME) {
  console.log("SKIP: no Chrome on this machine, so the arrival run is unproven here");
  process.exit(0);
}
if (typeof WebSocket === "undefined") {
  console.log("SKIP: this node has no global WebSocket (needs 22+), so the arrival run is unproven here");
  process.exit(0);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((resolve) => {
  const server = net.createServer();
  server.listen(0, "127.0.0.1", () => { const { port } = server.address(); server.close(() => resolve(port)); });
});

let failures = 0;
const check = (ok, message) => {
  if (ok) console.log("ok    " + message);
  else { console.log("FAIL  " + message); failures += 1; }
};

const httpPort = await freePort();
const http = spawn("python3", ["-m", "http.server", String(httpPort), "--bind", "127.0.0.1"], { cwd: ROOT, stdio: "ignore" });
const debugPort = await freePort();
// KAPALA_BLOCK_ENGINE=1 reproduces the CI runner that cannot reach the CDN the
// Python runtime comes from, so the failure message can be read rather than guessed.
const extraArgs = process.env.KAPALA_BLOCK_ENGINE
  ? ["--host-resolver-rules=MAP cdn.jsdelivr.net 127.0.0.1, MAP fastly.jsdelivr.net 127.0.0.1, MAP unpkg.com 127.0.0.1"]
  : [];
const chrome = spawn(CHROME, ["--headless=new", "--remote-debugging-port=" + debugPort, "--no-sandbox",
  "--disable-gpu", "--disable-dev-shm-usage", "--window-size=1280,900", ...extraArgs, "about:blank"], { stdio: "ignore" });

let wsUrl = null;
for (let i = 0; i < 80; i++) {
  try {
    const targets = await (await fetch("http://127.0.0.1:" + debugPort + "/json/list")).json();
    const page = targets.find((t) => t.type === "page");
    if (page) { wsUrl = page.webSocketDebuggerUrl; break; }
  } catch (e) { /* not up yet */ }
  await sleep(250);
}

const ws = new WebSocket(wsUrl);
let nextId = 1;
const pending = new Map();
ws.addEventListener("message", (event) => {
  const msg = JSON.parse(event.data);
  if (msg.id && pending.has(msg.id)) {
    const { resolve, reject } = pending.get(msg.id);
    pending.delete(msg.id);
    msg.error ? reject(new Error(JSON.stringify(msg.error))) : resolve(msg.result);
  }
});
await new Promise((r) => ws.addEventListener("open", r, { once: true }));
const send = (method, params = {}) => {
  const id = nextId++;
  ws.send(JSON.stringify({ id, method, params }));
  return new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
};
const evaluate = async (expression) => {
  const result = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
  if (result.exceptionDetails) throw new Error(JSON.stringify(result.exceptionDetails));
  return result.result.value;
};
await send("Page.enable");

const base = "http://127.0.0.1:" + httpPort + "/";
const navigate = async (url) => {
  await send("Page.navigate", { url });
  for (let i = 0; i < 100; i++) {
    if ((await evaluate("document.readyState").catch(() => "")) === "complete") break;
    await sleep(200);
  }
};

/* Wait for a value, with a deadline. Returns the last value it saw, so the
   failure message can quote what the page actually said. */
async function waitFor(expression, pattern, deadlineMs = 120000) {
  const until = Date.now() + deadlineMs;
  let value = "";
  while (Date.now() < until) {
    value = (await evaluate(expression).catch(() => "")) || "";
    if (pattern.test(value)) return value;
    await sleep(400);
  }
  return value;
}

const OUT = "(document.getElementById('out')||{}).textContent||''";
const STATUS = "(document.getElementById('status')||{}).textContent||''";

/* The engine is a 10 MB Python runtime from a CDN. A cold runner can fail to
   fetch it, and that is a different failure from a scan that produced nothing:
   say which one happened, and what the page said while it waited. */
const ENGINE = "document.documentElement.dataset.engine || ''";
const ENGINE_DEADLINE = Number(process.env.KAPALA_ENGINE_DEADLINE_MS || 180000);
async function engineReady() {
  const state = await waitFor(ENGINE, /ready|failed/, ENGINE_DEADLINE);
  if (state === "ready") return state;
  const status = await evaluate(STATUS).catch(() => "");
  const hint = await evaluate("(document.getElementById('hint')||{}).textContent||''").catch(() => "");
  throw new Error("the engine never became ready after " + Math.round(ENGINE_DEADLINE / 1000) + "s: data-engine=" +
    JSON.stringify(state || "(unset)") + ", the page says " + JSON.stringify(status || "(nothing)") +
    (hint ? ", hint " + JSON.stringify(hint) : "") +
    ". The Python runtime is a ~10 MB download from a CDN, so this is the engine failing to load, not the scan producing nothing.");
}

try {
  await navigate(base + "console.html?run=1&trace=examples/sample-trace.jsonl");
  const engine = await engineReady();
  const sample = await waitFor(OUT, /7 findings/);
  if (!/7 findings/.test(sample)) {
    console.log("      the engine reported: " + engine);
  }
  check(/7 findings/.test(sample), "cold load of the entry URL scanned with no press: " +
    ((sample.match(/^\d+ events in .*$/m) || [sample.slice(-90)])[0]));
  const hint = await evaluate("(document.getElementById('hint')||{}).textContent||''");
  check(/ran on arrival from the link/.test(hint), "the console says the scan came from the link: " + hint);

  await navigate(base + "console.html?run=1&trace=examples/quiet-trace.jsonl");
  const quiet = await waitFor(OUT, /0 findings/);
  check(/0 findings/.test(quiet), "a second trace through the same entry point gives a different result: " +
    ((quiet.match(/^\d+ events in .*$/m) || [quiet.slice(-90)])[0]));

  await navigate(base + "index.html");
  const href = await evaluate("(() => { const a = document.querySelector('a.btn.btn-primary'); return a ? a.getAttribute('href') : null; })()");
  check(href === "./console.html?run=1&trace=examples/sample-trace.jsonl",
    "the landing page's Use now names the run and the trace: " + href);
  await evaluate("(() => { document.querySelector('a.btn.btn-primary').click(); return true; })()");
  const clicked = await waitFor(OUT, /7 findings/);
  check(/7 findings/.test(clicked), "a click on Use now lands on that scan: " +
    ((clicked.match(/^\d+ events in .*$/m) || [clicked.slice(-90)])[0]));
} catch (error) {
  console.log("FAIL  " + error.message);
  failures += 1;
} finally {
  ws.close();
  chrome.kill();
  http.kill();
}

console.log(failures ? "\n" + failures + " arrival checks failed" : "\narrival checks passed");
process.exit(failures ? 1 : 0);
