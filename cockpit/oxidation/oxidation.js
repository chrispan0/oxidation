"use strict";
/* Oxidation Cockpit plugin: read-only views over `oxctl --json`.
 *
 * cockpit.spawn runs oxctl as the logged-in Cockpit user (no
 * superuser escalation is requested), so this works unprivileged
 * exactly like `oxctl status` in a terminal. Mutating oxctl paths
 * (update/rollback --apply) are deliberately not wired up here.
 * All host-supplied strings are rendered with textContent only.
 */

const STATUS_FIELDS = [
  ["hostname", "Hostname"],
  ["os", "Operating system"],
  ["os_id", "OS ID"],
  ["kernel", "Kernel"],
  ["arch", "Architecture"],
  ["uptime_secs", "Uptime (seconds)"],
  ["load", "Load"],
  ["usr_readonly", "/usr read-only"],
  ["ostree_booted", "OSTree-booted"],
  ["bootc_present", "bootc present"],
];

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  node.textContent = text === undefined || text === null ? "unknown" : String(text);
  return node;
}

function renderStatus(status) {
  const dl = document.getElementById("status");
  dl.replaceChildren();
  for (const [key, label] of STATUS_FIELDS) {
    if (!(key in status)) continue;
    const row = el("div", "", "row");
    row.append(el("dt", label), el("dd", status[key]));
    dl.append(row);
  }
  if (!dl.children.length) {
    const row = el("div", "", "row");
    row.append(el("dt", "State"), el("dd", "oxctl returned no known fields"));
    dl.append(row);
  }
}

function renderDoctor(doctor) {
  const summary = document.getElementById("doctor-summary");
  const list = document.getElementById("doctor");
  const checks = Array.isArray(doctor.checks) ? doctor.checks : [];
  summary.textContent =
    `${doctor.fails ?? "?"} fail, ${doctor.warns ?? "?"} warn, ` +
    `${checks.length} checks total.`;
  list.replaceChildren();
  for (const check of checks) {
    const level = String(check.level || "unknown").toLowerCase();
    const item = document.createElement("li");
    item.append(
      el("span", level.toUpperCase(), `level level-${level}`),
      el("span", check.check, "name"),
      el("span", check.detail, "detail"),
    );
    list.append(item);
  }
}

function showError(where, message) {
  const note = document.getElementById("note");
  note.textContent = ` ${where} failed: ${message}`;
}

/* oxctl doctor exits 1 when a check FAILs, and cockpit.spawn rejects
 * on non-zero exit while still delivering stdout. Parse stdout first;
 * only treat it as an error when there is no usable JSON. */
async function runOxctl(args) {
  let stdout = "";
  try {
    stdout = await cockpit.spawn(["oxctl", ...args], { err: "message" });
  } catch (error) {
    stdout = (error && error.message) || "";
    if (!stdout.trim().startsWith("{")) {
      throw new Error(
        stdout.trim() ||
          "oxctl not found or not executable (is it installed in PATH?)",
      );
    }
  }
  return JSON.parse(stdout);
}

async function refresh() {
  const note = document.getElementById("note");
  note.textContent = " Refreshing…";
  let ok = true;
  try {
    renderStatus(await runOxctl(["status", "--json"]));
  } catch (error) {
    ok = false;
    showError("oxctl status", error.message);
  }
  try {
    renderDoctor(await runOxctl(["doctor", "--json"]));
  } catch (error) {
    ok = false;
    document.getElementById("doctor-summary").textContent =
      `Doctor unavailable: ${error.message}`;
  }
  if (ok) note.textContent = ` Updated ${new Date().toLocaleTimeString()}.`;
}

if (typeof cockpit === "undefined" || typeof cockpit.spawn !== "function") {
  document.getElementById("fallback").hidden = false;
  document.getElementById("refresh").disabled = true;
} else {
  document.getElementById("refresh").addEventListener("click", refresh);
  refresh();
}
