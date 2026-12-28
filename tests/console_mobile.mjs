// Measures the console at 390x844 in real headless Chrome, the width the shruti
// lane measures at, and fails on a control that leaves the viewport or a box that
// clips its own text.
//
// The DOM stub in console_harness.mjs cannot compute layout, so this is where the
// layout claims are checked: overflow is measured, not eyeballed.
//
//   node tests/console_mobile.mjs
//
// Skips (exit 0 with a printed SKIP) when there is no Chrome or no python3, so a
// developer without a browser still gets a truthful result instead of a pass.

import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { spawn, execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CHROME = ["/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium"].find((p) => fs.existsSync(p));
const WIDTH = 390;
const HEIGHT = 844;

if (!CHROME) {
  console.log("SKIP: no Chrome on this machine, so the 390px layout is unproven here");
  process.exit(0);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function freePort() {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

const httpPort = await freePort();
const debugPort = await freePort();
const http = spawn("python3", ["-m", "http.server", String(httpPort), "--bind", "127.0.0.1"], { cwd: ROOT, stdio: "ignore" });
const chrome = spawn(CHROME, [
  "--headless=new",
  "--remote-debugging-port=" + debugPort,
  "--no-sandbox",
  "--disable-gpu",
  "--disable-dev-shm-usage",
  "--hide-scrollbars",
  "--window-size=" + WIDTH + "," + HEIGHT,
  "about:blank",
], { stdio: "ignore" });

let failures = 0;
function check(condition, message) {
  if (condition) {
    console.log("ok    " + message);
  } else {
    console.log("FAIL  " + message);
    failures += 1;
  }
}

try {
  let wsUrl = null;
  for (let i = 0; i < 80; i++) {
    try {
      const targets = await (await fetch("http://127.0.0.1:" + debugPort + "/json/list")).json();
      const page = targets.find((t) => t.type === "page");
      if (page) { wsUrl = page.webSocketDebuggerUrl; break; }
    } catch (e) { /* not up yet */ }
    await sleep(250);
  }
  if (!wsUrl) throw new Error("chrome did not expose a page target");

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
  await send("Emulation.setDeviceMetricsOverride", { width: WIDTH, height: HEIGHT, deviceScaleFactor: 2, mobile: true });
  await send("Page.navigate", { url: "http://127.0.0.1:" + httpPort + "/console.html" });

  let status = "";
  for (let i = 0; i < 240; i++) {
    status = await evaluate("(document.getElementById('status')||{textContent:''}).textContent");
    if (/engine ready/.test(status)) break;
    if (/did not load/.test(status)) throw new Error("the engine failed to load: " + status);
    await sleep(500);
  }
  check(/engine ready/.test(status), "the engine loads at 390x844: " + status);

  await evaluate("document.querySelector('.paste').open = true");
  await sleep(250);

  const metrics = JSON.parse(await evaluate(`(function(){
    function box(sel){var el=document.querySelector(sel);if(!el)return null;var r=el.getBoundingClientRect();
      return {sel:sel,left:Math.round(r.left),right:Math.round(r.right),width:Math.round(r.width),
              scrollH:el.scrollHeight,clientH:el.clientHeight,scrollW:el.scrollWidth,clientW:el.clientWidth};}
    return JSON.stringify({
      viewport: window.innerWidth,
      docScrollW: document.documentElement.scrollWidth,
      boxes: ["#trace","#pick","#run","#hint","#paste","#usepaste",".paste",".term",".term .termbar",".console-head","#status","#out"]
        .map(box).filter(Boolean)
    });})()`));

  check(metrics.viewport === WIDTH, "viewport is " + metrics.viewport + "px wide");
  check(
    metrics.docScrollW <= WIDTH,
    "nothing scrolls sideways: document scrollWidth " + metrics.docScrollW + " at viewport " + WIDTH
  );

  for (const box of metrics.boxes) {
    check(box.right <= WIDTH && box.left >= 0, box.sel + " stays inside the viewport (left " + box.left + ", right " + box.right + ")");
    check(
      box.scrollH <= box.clientH + 1,
      box.sel + " does not clip its own text (content " + box.scrollH + "px in a " + box.clientH + "px box)"
    );
  }

  // The controls have to work at this width, not only fit.
  const sample = fs.readFileSync(path.join(ROOT, "examples", "sample-trace.jsonl"), "utf8");
  await evaluate(
    "(function(){var t=document.getElementById('paste');t.value=" + JSON.stringify(sample) + ";" +
    "document.getElementById('usepaste').click();})()"
  );
  for (let i = 0; i < 160; i++) {
    const current = await evaluate("document.getElementById('status').textContent");
    if (!/scanning/.test(current)) break;
    await sleep(250);
  }
  await sleep(500);
  const after = JSON.parse(await evaluate(
    "JSON.stringify({status:document.getElementById('status').textContent," +
    "out:document.getElementById('out').innerText.slice(0,200)})"
  ));
  check(/7 findings/.test(after.status), "a pasted trace scans at 390px: " + after.status);
  check(/KPL-2026-001/.test(after.out), "the findings render at 390px");

  // the panel of raw events is new UI: open one at this width and measure it
  const panel = JSON.parse(await evaluate(`(function(){
    var details = document.querySelector('#evidence details');
    if (!details) return JSON.stringify({present:false});
    details.open = true;
    var panelEl = document.getElementById('evidence');
    var pre = details.querySelector('pre');
    var pb = panelEl.getBoundingClientRect();
    return JSON.stringify({present:true,
      panelRight: Math.round(pb.right), panelScrollW: panelEl.scrollWidth, panelClientW: panelEl.clientWidth,
      preScrollW: pre ? pre.scrollWidth : 0, preClientW: pre ? pre.clientWidth : 0,
      text: (pre ? pre.textContent : '').slice(0, 40)});})()`));
  check(panel.present, "a finding's raw events are there to open");
  check(panel.panelRight <= WIDTH, "the events panel stays inside the viewport (right " + panel.panelRight + ")");
  check(panel.panelScrollW <= panel.panelClientW + 1, "the events panel does not scroll sideways (" + panel.panelScrollW + "/" + panel.panelClientW + ")");
  check(panel.preScrollW <= panel.preClientW + 1, "a raw event line wraps instead of overflowing (" + panel.preScrollW + "/" + panel.preClientW + ")");

  const again = JSON.parse(await evaluate(`(function(){
    var d=document.documentElement, bar=document.querySelector('.term .termbar');
    return JSON.stringify({docScrollW:d.scrollWidth, vw:window.innerWidth,
      barScrollH:bar.scrollHeight, barClientH:bar.clientHeight});})()`));
  check(again.docScrollW <= again.vw, "still no sideways scroll after a scan (" + again.docScrollW + "/" + again.vw + ")");
  check(
    again.barScrollH <= again.barClientH + 1,
    "the terminal bar still fits its text after a scan (" + again.barScrollH + " in " + again.barClientH + ")"
  );

  const image = await send("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
  const shot = path.join(os.homedir(), "kapala-console-390.png");
  fs.writeFileSync(shot, Buffer.from(image.data, "base64"));
  console.log("\nscreenshot: " + shot);

  ws.close();
} catch (error) {
  console.log("FAIL  " + error.message);
  failures += 1;
} finally {
  chrome.kill();
  http.kill();
}

console.log(failures ? "\n" + failures + " layout checks failed" : "\n390x844 layout checks passed");
process.exit(failures ? 1 : 0);
