// Proves the console's runtime loader: the script is pinned by hash, and when the
// first edge is blocked the second one still boots the engine.
//
// A fallback that is only written down is not a control, so case 2 blocks
// cdn.jsdelivr.net at the network layer and requires the page to reach
// "engine ready" anyway.
//
//   node tests/console_boot.mjs
//
// Skips (exit 0 with SKIP printed) without node's Chrome or python3.

import fs from "node:fs";
import net from "node:net";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CHROME = ["/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium"].find((p) => fs.existsSync(p));

if (!CHROME) {
  console.log("SKIP: no Chrome on this machine, so the runtime loader is unproven here");
  process.exit(0);
}

// This file drives Chrome over the DevTools protocol, which needs a global
// WebSocket: node 22 has one, node 20 does not. Say so rather than throwing
// "WebSocket is not defined" from inside a check that then looks like a product
// failure. CI runs node 22.
if (typeof WebSocket === "undefined") {
  console.log("SKIP: this node has no global WebSocket (needs 22+), so the runtime loader is unproven here");
  process.exit(0);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((resolve) => {
  const server = net.createServer();
  server.listen(0, "127.0.0.1", () => {
    const { port } = server.address();
    server.close(() => resolve(port));
  });
});

let failures = 0;
function check(condition, message) {
  if (condition) console.log("ok    " + message);
  else { console.log("FAIL  " + message); failures += 1; }
}

const httpPort = await freePort();
const http = spawn("python3", ["-m", "http.server", String(httpPort), "--bind", "127.0.0.1"], { cwd: ROOT, stdio: "ignore" });

async function session({ blockPrimary }) {
  const debugPort = await freePort();
  const chrome = spawn(CHROME, [
    "--headless=new",
    "--remote-debugging-port=" + debugPort,
    "--no-sandbox",
    "--disable-gpu",
    "--disable-dev-shm-usage",
    "--window-size=1280,900",
    "about:blank",
  ], { stdio: "ignore" });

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
  await send("Network.enable");
  if (blockPrimary) await send("Network.setBlockedURLs", { urls: ["*cdn.jsdelivr.net*"] });
  await send("Page.navigate", { url: "http://127.0.0.1:" + httpPort + "/console.html" });

  let status = "";
  for (let i = 0; i < 240; i++) {
    status = await evaluate("(document.getElementById('status')||{textContent:''}).textContent");
    if (/engine ready/.test(status) || /could not be downloaded/.test(status)) break;
    await sleep(500);
  }
  const tags = JSON.parse(await evaluate(
    "JSON.stringify([...document.scripts].filter(s => /pyodide/.test(s.src))" +
    ".map(s => ({src: s.src.split('/')[2], integrity: (s.integrity||'').slice(0, 7), crossorigin: s.crossOrigin})))"
  ));
  ws.close();
  chrome.kill();
  return { status, tags };
}

try {
  const normal = await session({ blockPrimary: false });
  check(/engine ready/.test(normal.status), "the engine boots from the first edge: " + normal.status);
  check(normal.tags.length > 0 && normal.tags.every((t) => t.integrity === "sha384-"), "every runtime script carries a sha384 pin");
  check(normal.tags.every((t) => t.crossorigin === "anonymous"), "the pinned script is fetched with CORS, which SRI requires");

  const fallback = await session({ blockPrimary: true });
  check(
    /engine ready/.test(fallback.status),
    "with the first edge blocked the engine still boots: " + fallback.status
  );
  check(
    fallback.tags.some((t) => /fastly/.test(t.src || "")),
    "the second edge is the one that served it: " + JSON.stringify(fallback.tags.map((t) => t.src))
  );
} catch (error) {
  console.log("FAIL  " + error.message);
  failures += 1;
} finally {
  http.kill();
}

console.log(failures ? "\n" + failures + " loader checks failed" : "\nloader checks passed");
process.exit(failures ? 1 : 0);
