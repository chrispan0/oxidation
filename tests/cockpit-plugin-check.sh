#!/bin/bash
# Cockpit plugin checks with a stub cockpit.spawn: no live Cockpit host.
set -euo pipefail
cd "$(dirname "$0")/.."
command -v node >/dev/null || { echo "FAIL: node is required" >&2; exit 1; }

node - <<'JS'
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const manifest = JSON.parse(fs.readFileSync("cockpit/oxidation/manifest.json", "utf8"));
for (const [name, entry] of Object.entries(manifest.menu)) {
  assert.ok(Array.isArray(entry.docs), `menu.${name}.docs must be an array`);
  for (const doc of entry.docs) {
    assert.equal(typeof doc.label, "string");
    assert.match(doc.url, /^https:\/\//);
  }
}
console.log("ok   manifest docs is a list of label/url objects");

const source = fs.readFileSync("cockpit/oxidation/oxidation.js", "utf8");

function node() {
  return {
    textContent: "",
    children: [],
    append(...items) { this.children.push(...items); },
    replaceChildren(...items) { this.children = items; },
    addEventListener(_type, callback) { this.click = callback; },
  };
}

/* Like cockpit.spawn: once .stream() is used the promise resolves with no
 * data, and a rejection carries only the error, never stdout. */
function load() {
  const nodes = {};
  const calls = [];
  const document = {
    getElementById: (id) => (nodes[id] ??= node()),
    createElement: node,
  };
  const cockpit = {
    spawn(argv) {
      let callback;
      const call = { command: argv[1] };
      const promise = new Promise((resolve, reject) => {
        call.finish = (stdout, error) => {
          if (stdout && callback) {
            // Two chunks: output is not guaranteed to arrive whole.
            callback(stdout.slice(0, 5));
            callback(stdout.slice(5));
          }
          if (error) reject(error);
          else resolve(callback ? "" : stdout);
        };
      });
      promise.stream = (fn) => { callback = fn; return promise; };
      calls.push(call);
      return promise;
    },
  };
  vm.runInNewContext(source, { document, cockpit });
  return { nodes, calls };
}

const settle = () => new Promise((resolve) => setImmediate(resolve));
const status = (hostname) => JSON.stringify({ hostname });
const doctor = (fails) =>
  JSON.stringify({ fails, warns: 0, checks: [{ level: "fail", check: "x", detail: "d" }] });
const host = (page) => page.nodes.status.children[0]?.children[1].textContent;

(async () => {
  let page = load();
  page.calls[0].finish(status("a"));
  await settle();
  page.calls[1].finish(doctor(1), new Error("oxctl exited with code 1"));
  await settle();
  assert.equal(host(page), "a");
  assert.match(page.nodes["doctor-summary"].textContent, /^1 fail, 0 warn, 1 checks/);
  assert.equal(page.nodes.doctor.children.length, 1);
  assert.match(page.nodes.note.textContent, /Updated/);
  console.log("ok   doctor report is shown when oxctl exits 1");

  page = load();
  page.calls[0].finish("", new Error("not-found"));
  await settle();
  assert.match(page.nodes.note.textContent, /oxctl status failed: not-found/);
  page.calls[1].finish("{\"fails\":", new Error("killed"));
  await settle();
  assert.equal(page.nodes["doctor-summary"].textContent, "Doctor unavailable: killed");
  assert.doesNotMatch(page.nodes.note.textContent, /Updated/);
  console.log("ok   launch failures and truncated output stay errors");

  // First refresh is slow in status; the second completes before it.
  for (const error of [undefined, new Error("late")]) {
    page = load();
    page.nodes.refresh.click();
    page.calls[1].finish(status("new"));
    await settle();
    page.calls[2].finish(doctor(0));
    await settle();
    const note = page.nodes.note.textContent;
    page.calls[0].finish(error ? "" : status("old"), error);
    await settle();
    assert.equal(page.calls.length, 3, "a stale refresh must not start doctor");
    assert.equal(host(page), "new");
    assert.equal(page.nodes.note.textContent, note);
  }

  // First refresh is slow in doctor.
  for (const error of [undefined, new Error("late")]) {
    page = load();
    page.calls[0].finish(status("old"));
    await settle();
    page.nodes.refresh.click();
    page.calls[2].finish(status("new"));
    await settle();
    page.calls[3].finish(doctor(0));
    await settle();
    page.nodes.note.textContent = "sentinel";
    page.calls[1].finish(error ? "" : doctor(9), error);
    await settle();
    assert.match(page.nodes["doctor-summary"].textContent, /^0 fail/);
    assert.equal(page.nodes.note.textContent, "sentinel");
  }
  console.log("ok   stale refresh results, errors and notes are ignored");
})().catch((error) => { console.error("FAIL:", error); process.exit(1); });
JS
