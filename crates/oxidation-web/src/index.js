"use strict";

const byId = id => document.getElementById(id);
const fields = ["hostname", "os", "os_id", "os_version", "kernel", "arch", "uptime"];

async function get(path, signal) {
  const response = await fetch(path, {headers: {Accept: "application/json"}, signal});
  // Session cookie expired or token rotated: reload into the login page.
  if (response.status === 401) { location.reload(); throw new Error("sign-in required"); }
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || "HTTP " + response.status);
  if (data.available === false) throw new Error(data.error);
  return data;
}

// The refresh button doubles as the in-flight guard: disabled while a request runs.
async function refreshHost() {
  const button = byId("refresh");
  const note = byId("host-note");
  if (button.disabled) return;
  button.disabled = true;
  note.textContent = "Refreshing…";
  try {
    const status = await get("/api/status");
    for (const field of fields) byId(field).textContent = String(status[field] ?? "unknown");
    note.textContent = "Updated " + new Date().toLocaleTimeString();
  } catch (error) {
    note.textContent = "Refresh failed — " + error.message;
  } finally {
    button.disabled = false;
  }
}
byId("refresh").addEventListener("click", refreshHost);

// Rebuilds the server-rendered health panel from /api/health with textContent only.
let healthBusy = false;
async function refreshHealth() {
  if (healthBusy) return;
  healthBusy = true;
  try {
    const data = await get("/api/health");
    const badge = level => {
      const span = document.createElement("span");
      span.className = "level " + (["pass", "warn", "fail", "unknown"].includes(level) ? level : "");
      span.textContent = String(level).toUpperCase();
      return span;
    };
    const overall = document.createElement("p");
    overall.append("Overall ", badge(data.level));
    const list = document.createElement("ul");
    list.className = "checks";
    for (const check of data.checks) {
      const item = document.createElement("li");
      const name = document.createElement("strong");
      name.textContent = check.name;
      item.append(badge(check.level), " ", name, " — " + check.detail);
      list.append(item);
    }
    byId("health-body").replaceChildren(overall, list);
    byId("health-note").textContent = "Updated " + new Date().toLocaleTimeString();
  } catch (error) {
    byId("health-note").textContent = "Health refresh failed — " + error.message;
  } finally {
    healthBusy = false;
  }
}

// Mirrors probes::valid_unit: valid systemd \xHH escapes are accepted
// for read-only detail/log queries (mutations stay stricter server-side).
function validUnit(unit) {
  if (unit.length > 128 || !unit.endsWith(".service") ||
      /^[.\\-]/.test(unit) || unit.includes("..")) return false;
  for (let i = 0; i < unit.length;) {
    if (unit[i] === "\\") {
      const hex = unit.slice(i + 2, i + 4);
      if (unit[i + 1] !== "x" || !/^[0-9A-Fa-f]{2}$/.test(hex) ||
          parseInt(hex, 16) === 0) return false;
      i += 4;
    } else if (/[A-Za-z0-9@._:-]/.test(unit[i])) {
      i += 1;
    } else {
      return false;
    }
  }
  return true;
}

// Last loaded list; search filters this client-side with no extra fetch.
let loaded = {units: [], truncated: false};
// Set when a non-quiet load fails: the cache is cleared then, and search
// must keep showing this failure instead of a row count for stale rows.
let servicesError = "";

// Failed-units banner. Decision: computed from the last loaded list only (the search
// box never affects it), worded "in the loaded list" so it never claims fleet-wide
// state: with an active/inactive state filter the list has no failed rows, so the
// banner is hidden then. Adds "(list truncated)" when the server capped the rows.
function updateBanner() {
  const failed = loaded.units.filter(service => service.active === "failed");
  const banner = byId("failed-banner");
  banner.hidden = !failed.length;
  if (!failed.length) { byId("failed-text").textContent = ""; return; }
  byId("failed-text").textContent = failed.length + " failed unit(s) in the loaded list" +
    (loaded.truncated ? " (list truncated)" : "") + ": " +
    failed.map(service => service.unit).join(", ");
  byId("failed-show").hidden = byId("state").value === "failed";
}

function renderServices() {
  const note = byId("services-note");
  const region = byId("service-region");
  const rows = byId("service-rows");
  if (servicesError) {
    rows.replaceChildren();
    region.hidden = true;
    note.textContent = servicesError;
    return;
  }
  const needle = byId("search").value.trim().toLowerCase();
  const shown = loaded.units.filter(service => !needle ||
    service.unit.toLowerCase().includes(needle) ||
    String(service.description).toLowerCase().includes(needle));
  rows.replaceChildren();
  for (const service of shown) {
    const row = rows.insertRow();
    const cell = row.insertCell();
    if (validUnit(service.unit)) {
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = service.unit;
      button.addEventListener("click", () => selectUnit(service.unit));
      cell.append(button);
    } else {
      cell.textContent = service.unit;
    }
    for (const key of ["load", "active", "sub", "description"]) {
      row.insertCell().textContent = service[key];
    }
  }
  region.hidden = !shown.length;
  note.textContent = shown.length + " of " + loaded.units.length + " units" +
    (loaded.truncated ? " (truncated)" : "");
}

let serviceRequest;
let servicesBusy = false;
// quiet: auto-refresh keeps the current table until new data arrives (no flicker).
async function loadServices(quiet = false) {
  serviceRequest?.abort();
  const controller = new AbortController();
  serviceRequest = controller;
  servicesBusy = true;
  const note = byId("services-note");
  const state = byId("state").value;
  if (!quiet) {
    // A new filter must never fall back to the previous filter's rows:
    // drop the cache and banner until this load succeeds. Quiet
    // auto-refresh keeps the current table instead (no flicker).
    loaded = {units: [], truncated: false};
    servicesError = "";
    updateBanner();
    byId("service-region").hidden = true;
    byId("service-rows").replaceChildren();
    note.textContent = "Loading services…";
  }
  try {
    const query = state ? "?" + new URLSearchParams({state}) : "";
    const data = await get("/api/services" + query, controller.signal);
    if (controller.signal.aborted) return;
    loaded = {units: data.units, truncated: !!data.truncated};
    servicesError = "";
    renderServices();
    updateBanner();
  } catch (error) {
    if (!controller.signal.aborted) {
      note.textContent = "Unavailable — " + error.message;
      if (!quiet) servicesError = note.textContent;
    }
  } finally {
    if (serviceRequest === controller) servicesBusy = false;
  }
}

let mutations = {enabled: false, units: [], allow_update_check: false, dry_run_only: false};
let selectedUnit = "";
async function loadMutations() {
  try {
    mutations = await get("/api/mutations");
  } catch { mutations = {enabled: false, units: []}; }
  byId("update-trigger").hidden = !(mutations.enabled && mutations.allow_update_check);
  updateMutationControls();
}
function updateMutationControls() {
  const allowed = mutations.enabled && mutations.units.includes(selectedUnit);
  byId("mutation-controls").hidden = !allowed;
  if (allowed) {
    byId("mutation-note").textContent = mutations.dry_run_only ?
      "Dry-run-only mode: previews only." : "Preview first; execution asks to confirm.";
  }
}
async function postMutation(path, note) {
  const send = async body => {
    const response = await fetch(path, {method: "POST",
      headers: {"Content-Type": "application/json", "X-Oxidation-CSRF": "1"},
      body: JSON.stringify(body)});
    if (response.status === 401) { location.reload(); throw new Error("sign-in required"); }
    const data = await response.json();
    if (!response.ok) {
      // Keep the structured body: executed/audit_recorded distinguish
      // "ran but unrecorded" from a refusal before anything ran.
      const error = new Error(data.error || "HTTP " + response.status);
      error.data = data;
      throw error;
    }
    return data;
  };
  const preview = await send({dry_run: true});
  if (mutations.dry_run_only) {
    note.textContent = "Dry run: would run " + preview.command.join(" ");
    return;
  }
  if (!confirm("Execute " + preview.confirm_required + "?\n" + preview.command.join(" "))) {
    note.textContent = "Cancelled after dry-run preview.";
    return;
  }
  let result;
  try {
    result = await send({dry_run: false, confirm: preview.confirm_required});
  } catch (error) {
    if (!error.data?.executed) throw error;
    // It ran (or may have): refresh the service state and tell the
    // operator to verify before retrying, instead of a generic
    // failure that reads like nothing happened. The unrecorded case
    // also means mutations are suspended until restart.
    loadServices();
    note.textContent = error.data.audit_recorded === false ?
      "Executed " + preview.confirm_required + ", but the audit outcome could not " +
        "be recorded; mutations are suspended until restart. Do not retry yet: " +
        "verify the unit's current state first (service list refreshed)." :
      "Execution of " + preview.confirm_required + " was attempted but reported " +
        (error.data.outcome || "failure") + ": " + error.message +
        " Verify the unit's current state before retrying (service list refreshed).";
    return;
  }
  note.textContent = "Executed " + result.confirm_required + " at " +
    new Date().toLocaleTimeString();
}
for (const button of document.querySelectorAll("[data-mutation]")) {
  button.addEventListener("click", async () => {
    const note = byId("mutation-note");
    button.disabled = true;
    try {
      await postMutation("/api/services/" + encodeURIComponent(selectedUnit) +
        "/" + button.dataset.mutation, note);
      loadServices();
    } catch (error) {
      note.textContent = "Mutation failed — " + error.message;
    } finally { button.disabled = false; }
  });
}
byId("update-trigger").addEventListener("click", async () => {
  const note = byId("update-note");
  try { await postMutation("/api/update/check", note); }
  catch (error) { note.textContent = "Update check trigger failed — " + error.message; }
});

let detailRequest;
async function selectUnit(unit) {
  selectedUnit = unit;
  updateMutationControls();
  detailRequest?.abort();
  const controller = new AbortController();
  detailRequest = controller;
  byId("log-unit").value = unit;
  byId("log-unit").setCustomValidity("");
  loadLogs();
  byId("detail").hidden = false;
  byId("detail-title").textContent = unit;
  const note = byId("detail-note");
  const list = byId("properties");
  list.replaceChildren();
  note.textContent = "Loading service detail…";
  try {
    const data = await get("/api/services/" + encodeURIComponent(unit), controller.signal);
    if (controller.signal.aborted) return;
    for (const [label, value] of Object.entries(data.properties)) {
      const row = document.createElement("div");
      row.className = "row";
      const key = document.createElement("dt");
      const field = document.createElement("dd");
      key.textContent = label;
      field.textContent = value;
      row.append(key, field);
      list.append(row);
    }
    note.textContent = list.children.length ? "Service properties loaded." : "No properties returned.";
  } catch (error) {
    if (!controller.signal.aborted) note.textContent = "Unavailable — " + error.message;
  }
}

let logRequest;
async function loadLogs() {
  const input = byId("log-unit");
  const unit = input.value;
  if (unit && !validUnit(unit)) {
    input.setCustomValidity("Enter a valid .service unit name.");
    input.reportValidity();
    return;
  }
  logRequest?.abort();
  const controller = new AbortController();
  logRequest = controller;
  const note = byId("logs-note");
  const output = byId("logs");
  const query = new URLSearchParams({lines: byId("lines").value});
  if (unit) query.set("unit", unit);
  if (byId("priority").value) query.set("priority", byId("priority").value);
  output.hidden = true;
  note.textContent = "Loading journal…";
  try {
    const data = await get("/api/logs?" + query, controller.signal);
    if (controller.signal.aborted) return;
    output.textContent = data.lines.join("\n");
    output.hidden = !data.lines.length;
    note.textContent = data.lines.length + " lines" + (data.truncated ? " (truncated)" : "");
  } catch (error) {
    if (!controller.signal.aborted) note.textContent = "Unavailable — " + error.message;
  }
}

byId("load-deployments").addEventListener("click", async event => {
  const button = event.currentTarget;
  const note = byId("deployments-note");
  const images = byId("deployment-images");
  button.disabled = true;
  images.hidden = true;
  note.textContent = "Loading deployments…";
  try {
    const data = await get("/api/deployments");
    for (const slot of ["booted", "staged", "rollback"]) {
      byId("deployment-" + slot).textContent = data[slot] ?? "None";
    }
    images.hidden = false;
    note.textContent = "Deployments loaded.";
  } catch (error) {
    note.textContent = "Unavailable — " + error.message;
  } finally {
    button.disabled = false;
  }
});

byId("load-storage").addEventListener("click", async event => {
  const button = event.currentTarget;
  const note = byId("storage-note");
  const region = byId("storage-region");
  const rows = byId("storage-rows");
  button.disabled = true;
  region.hidden = true;
  rows.replaceChildren();
  note.textContent = "Loading storage…";
  try {
    const data = await get("/api/storage");
    for (const mount of data.mounts) {
      const row = rows.insertRow();
      for (const key of ["mountpoint", "source", "filesystem", "size", "used", "avail", "use_percent"]) {
        row.insertCell().textContent = mount[key] ?? "—";
      }
    }
    region.hidden = !data.mounts.length;
    note.textContent = data.mounts.length ? "Storage loaded." : "No mounts found.";
  } catch (error) {
    note.textContent = "Unavailable — " + error.message;
  } finally {
    button.disabled = false;
  }
});

byId("load-network").addEventListener("click", async event => {
  const button = event.currentTarget;
  const note = byId("network-note");
  const region = byId("network-region");
  const rows = byId("network-rows");
  button.disabled = true;
  region.hidden = true;
  rows.replaceChildren();
  note.textContent = "Loading network…";
  try {
    const data = await get("/api/net");
    for (const iface of data.interfaces) {
      const row = rows.insertRow();
      const name = iface.loopback ? iface.name + " (loopback)" : iface.name;
      for (const value of [name, iface.operstate, iface.mac_address, iface.mtu, iface.speed_mbps, iface.rx_bytes, iface.tx_bytes]) {
        row.insertCell().textContent = value ?? "—";
      }
    }
    region.hidden = !data.interfaces.length;
    note.textContent = data.interfaces.length ? "Network loaded." : "No interfaces found.";
  } catch (error) {
    note.textContent = "Unavailable — " + error.message;
  } finally {
    button.disabled = false;
  }
});

byId("update-check").addEventListener("click", async () => {
  const button = byId("update-check");
  const note = byId("update-note");
  const output = byId("update-output");
  button.disabled = true;
  output.hidden = true;
  note.textContent = "Checking for updates…";
  try {
    const response = await fetch("/api/update/check");
    if (response.status === 401) { location.reload(); throw new Error("sign-in required"); }
    const data = await response.json();
    if (!response.ok) throw new Error(data.error || "HTTP " + response.status);
    const message = !data.available ? "Unavailable — " + data.error :
      data.update_available === true ? "Update available" :
      data.update_available === false ? "No update available" : "Update availability unknown";
    const time = new Date(data.checked_at_unix * 1000).toLocaleString();
    note.textContent = message + " · " + (data.cached ? "Cached check" : "Checked") + " " + time +
      (data.truncated ? " · Output truncated" : "");
    output.textContent = (data.lines || []).join("\n");
    output.hidden = !output.textContent;
  } catch (error) {
    note.textContent = "Check failed — " + error.message;
  } finally {
    button.disabled = false;
  }
});

byId("log-unit").addEventListener("input", event => event.target.setCustomValidity(""));
byId("logs-form").addEventListener("submit", event => {
  event.preventDefault();
  loadLogs();
});
byId("state").addEventListener("change", () => loadServices());
byId("search").addEventListener("input", renderServices);
byId("failed-show").addEventListener("click", () => {
  byId("state").value = "failed";
  loadServices();
});

// Auto-refresh: off by default. Host, health and services only (never logs or the
// update check). Skips a tick while the tab is hidden or a request is still in flight.
let autoTimer;
function autoTick() {
  if (document.hidden) return;
  refreshHost();
  refreshHealth();
  if (!servicesBusy) loadServices(true);
}
byId("auto-refresh").addEventListener("change", event => {
  clearInterval(autoTimer);
  autoTimer = undefined;
  if (event.target.checked) autoTimer = setInterval(autoTick, 30000);
});
for (const element of document.querySelectorAll("[data-enhance]")) element.hidden = false;
loadServices();
loadMutations();
