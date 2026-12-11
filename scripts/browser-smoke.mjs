// Chrome integration + screenshot evidence; Node 22+ and a running lab required.
import { spawn } from "node:child_process";
import {
  mkdtemp,
  readFile,
  readdir,
  rm,
  writeFile,
  mkdir,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";

const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const profile = await mkdtemp(join(tmpdir(), "pqc-lab-browser-"));
const chrome = spawn(
  process.env.CHROME_BIN ||
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  [
    "--headless=new",
    "--remote-debugging-port=0",
    "--remote-debugging-address=127.0.0.1",
    "--no-first-run",
    "--no-default-browser-check",
    "--window-size=1440,1100",
    `--user-data-dir=${profile}`,
    process.env.PQC_LAB_URL || "http://127.0.0.1:8769",
  ],
  { stdio: "ignore" },
);
let socket;
let spawnError;
chrome.on("error", (error) => {
  spawnError = error;
});
try {
  let port;
  for (let i = 0; i < 80; i++) {
    if (spawnError) throw spawnError;
    try {
      port = (
        await readFile(join(profile, "DevToolsActivePort"), "utf8")
      ).split("\n")[0];
      break;
    } catch {
      await delay(100);
    }
  }
  assert(port, "Chrome debugging endpoint did not start");
  const pages = await (
    await fetch(`http://127.0.0.1:${port}/json/list`)
  ).json();
  socket = new WebSocket(
    pages.find((p) => p.type === "page").webSocketDebuggerUrl,
  );
  await new Promise((resolve, reject) => {
    socket.onopen = resolve;
    socket.onerror = reject;
  });
  let nextId = 0;
  const pending = new Map();
  const exceptions = [];
  socket.onmessage = (event) => {
    const data = JSON.parse(event.data);
    if (data.method === "Runtime.exceptionThrown") exceptions.push(data.params);
    const waiter = pending.get(data.id);
    if (waiter) {
      pending.delete(data.id);
      data.error ? waiter.reject(data.error) : waiter.resolve(data.result);
    }
  };
  const send = (method, params = {}) =>
    new Promise((resolve, reject) => {
      const id = ++nextId;
      const timeout = setTimeout(() => {
        pending.delete(id);
        reject(new Error(`CDP timeout: ${method}`));
      }, 15000);
      pending.set(id, {
        resolve: (data) => {
          clearTimeout(timeout);
          resolve(data);
        },
        reject: (error) => {
          clearTimeout(timeout);
          reject(error);
        },
      });
      socket.send(JSON.stringify({ id, method, params }));
    });
  const evaluate = async (expression) => {
    const result = await send("Runtime.evaluate", {
      expression,
      returnByValue: true,
      awaitPromise: true,
    });
    if (result.exceptionDetails)
      throw new Error(JSON.stringify(result.exceptionDetails));
    return result.result.value;
  };
  await send("Runtime.enable");
  await send("Page.enable");
  for (let i = 0; i < 100; i++) {
    if (
      await evaluate(
        "document.getElementById('health')?.textContent.includes('Local server ready')",
      )
    )
      break;
    await delay(100);
  }
  assert.equal(
    await evaluate("document.getElementById('run').disabled"),
    false,
  );
  await evaluate("document.getElementById('run').click()");
  for (let i = 0; i < 200; i++) {
    if (
      await evaluate(
        "document.getElementById('status').textContent.startsWith('Experiment complete.')",
      )
    )
      break;
    await delay(100);
  }
  assert.equal(
    await evaluate("document.getElementById('check-count').textContent"),
    "22 / 22 checks",
  );
  assert.equal(
    await evaluate("document.querySelectorAll('#tls-cards article').length"),
    2,
  );
  assert.equal(
    await evaluate("document.querySelectorAll('#token-rows .success').length"),
    2,
  );
  assert.equal(
    await evaluate("document.getElementById('download').disabled"),
    false,
  );
  const downloads = join(profile, "downloads");
  await mkdir(downloads);
  await send("Browser.setDownloadBehavior", {
    behavior: "allow",
    downloadPath: downloads,
  });
  await evaluate("document.getElementById('download').click()");
  let exported;
  for (let i = 0; i < 50; i++) {
    const filename = (await readdir(downloads)).find((name) =>
      name.endsWith(".json"),
    );
    if (filename) {
      exported = JSON.parse(await readFile(join(downloads, filename), "utf8"));
      break;
    }
    await delay(100);
  }
  assert.equal(exported?.schema_version, 1, "JSON download did not complete");
  assert.equal(exported.tokens.algorithms[1].signature_bytes, 3309);
  await evaluate(
    "document.querySelector('.token-detail').open=true; document.getElementById('algorithm').value='ML-DSA-65'; document.getElementById('algorithm').dispatchEvent(new Event('change'))",
  );
  const exportedPqcToken = exported.tokens.algorithms.find(
    (algorithm) => algorithm.algorithm === "ML-DSA-65",
  ).sample_token;
  assert.equal(typeof exportedPqcToken, "string");
  assert(exportedPqcToken.length > 0, "Exported PQC token is empty");
  assert.equal(
    await evaluate("document.getElementById('jwt').value"),
    exportedPqcToken,
    "Selected PQC token does not match the measured JSON export",
  );
  await evaluate("document.getElementById('interop-run').click()");
  for (let i = 0; i < 600; i++) {
    if (await evaluate("!document.getElementById('interop-run').disabled"))
      break;
    await delay(100);
  }
  assert.equal(
    await evaluate("document.getElementById('interop-count').textContent"),
    "54 / 54 matched outcomes",
  );
  assert.equal(
    await evaluate(
      "document.querySelectorAll('#interop-matrix .http-verdict.success').length",
    ),
    3,
  );
  assert.equal(
    await evaluate(
      "document.querySelectorAll('#interop-matrix .http-verdict.amber').length",
    ),
    1,
  );
  assert.equal(
    await evaluate("document.querySelectorAll('#interop-results tr').length"),
    54,
  );
  assert.equal(
    await evaluate("document.getElementById('interop-download').disabled"),
    false,
  );
  await evaluate("document.getElementById('interop-download').click()");
  let interopExport;
  for (let i = 0; i < 50; i++) {
    const filename = (await readdir(downloads)).find(
      (name) =>
        name.startsWith("pqc-spring-compatibility-") && name.endsWith(".json"),
    );
    if (filename) {
      interopExport = JSON.parse(
        await readFile(join(downloads, filename), "utf8"),
      );
      break;
    }
    await delay(100);
  }
  assert.equal(
    interopExport?.summary?.passed,
    54,
    "Spring JSON export did not contain the measured results",
  );
  assert.equal(
    interopExport.results.find(
      (row) =>
        row.algorithm === "ML-DSA-65" &&
        row.profile === "legacy" &&
        row.scenario === "valid",
    ).status,
    401,
  );
  await mkdir("evidence", { recursive: true });
  let shot = await send("Page.captureScreenshot", {
    format: "png",
    captureBeyondViewport: false,
  });
  await writeFile(
    "evidence/spring-desktop.png",
    Buffer.from(shot.data, "base64"),
  );
  await evaluate(
    "document.getElementById('interop').scrollIntoView({behavior:'instant'})",
  );
  shot = await send("Page.captureScreenshot", {
    format: "png",
    captureBeyondViewport: false,
  });
  await writeFile(
    "evidence/spring-results.png",
    Buffer.from(shot.data, "base64"),
  );
  await evaluate("window.scrollTo({top:0,behavior:'instant'})");
  await send("Emulation.setDeviceMetricsOverride", {
    width: 390,
    height: 844,
    deviceScaleFactor: 1,
    mobile: true,
  });
  await delay(150);
  assert(
    await evaluate("document.documentElement.scrollWidth <= window.innerWidth"),
    "Mobile page overflows horizontally",
  );
  shot = await send("Page.captureScreenshot", {
    format: "png",
    captureBeyondViewport: false,
  });
  await writeFile(
    "evidence/spring-mobile.png",
    Buffer.from(shot.data, "base64"),
  );
  assert.equal(exceptions.length, 0, "Uncaught browser exceptions");
  console.log(
    "Chrome: legacy 22 checks + Spring 54 HTTP outcomes + both JSON downloads + ML-DSA token selection passed; desktop/results/mobile screenshots saved; no uncaught exceptions.",
  );
} finally {
  socket?.close();
  const stopped = new Promise((resolve) => chrome.once("exit", resolve));
  chrome.kill("SIGTERM");
  await Promise.race([stopped, delay(3000)]);
  await rm(profile, { recursive: true, force: true, maxRetries: 3 });
}
