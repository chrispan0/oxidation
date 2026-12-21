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

byId("refresh").addEventListener("click", async () => {
  const button = byId("refresh");
  const note = byId("host-note");
  button.disabled = true;
  note.textContent = "Refreshing…";
  try {
    const status = await get("/api/status");
    for (const field of fields) byId(field).textContent = String(status[field]);
    note.textContent = "Updated " + new Date().toLocaleTimeString();
  } catch (error) {
    note.textContent = "Refresh failed — " + error.message;
  } finally {
    button.disabled = false;
  }
});

function validUnit(unit) {
  return unit.length <= 128 && unit.endsWith(".service") &&
    !/[^A-Za-z0-9@._:-]/.test(unit) && !/^[.-]/.test(unit) && !unit.includes("..");
}

let serviceRequest;
async function loadServices() {
  serviceRequest?.abort();
  const controller = new AbortController();
  serviceRequest = controller;
  const note = byId("services-note");
  const region = byId("service-region");
  const rows = byId("service-rows");
  const state = byId("state").value;
  region.hidden = true;
  rows.replaceChildren();
  note.textContent = "Loading services…";
  try {
    const query = state ? "?" + new URLSearchParams({state}) : "";
    const data = await get("/api/services" + query, controller.signal);
    if (controller.signal.aborted) return;
    for (const service of data.units) {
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
    region.hidden = !data.units.length;
    note.textContent = data.units.length + " units shown" + (data.truncated ? " (truncated)" : "");
  } catch (error) {
    if (!controller.signal.aborted) note.textContent = "Unavailable — " + error.message;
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
    if (!response.ok) throw new Error(data.error || "HTTP " + response.status);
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
  const result = await send({dry_run: false, confirm: preview.confirm_required});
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
byId("state").addEventListener("change", loadServices);
for (const element of document.querySelectorAll("[data-enhance]")) element.hidden = false;
loadServices();
loadMutations();
