"use strict";

const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);
let ready = false;
let busy = false;

function message(text, isError = false) {
  $("message").textContent = text;
  $("message").classList.toggle("error", isError);
}

function setBusy(value) {
  busy = value;
  $("derive").disabled = busy || !ready;
  $("initialize").disabled = busy;
  $("retry").disabled = busy;
  $("identifier").disabled = busy;
  $("select-file").disabled = busy;
  $("secret").disabled = busy;
  $("derive").textContent = busy ? "Working…" : "Derive password";
}

function clearResult() {
  $("password").value = "";
  $("result").hidden = true;
}

function showStatus(status) {
  ready = status.initialized;
  $("config-path").textContent = status.path;
  $("version").textContent = status.version;
  $("status-badge").textContent = ready ? "Ready" : "Not initialized";
  $("status-badge").classList.toggle("ready", ready);
  $("vault-description").textContent = ready
    ? "Your vault is ready. Keep a backup of this configuration."
    : "Create a vault to generate a unique salt for your passwords.";
  $("initialize").hidden = ready;
  $("retry").hidden = true;
  $("fingerprint-row").hidden = !ready;
  $("fingerprint").textContent = status.fingerprint ?? "";
  setBusy(false);
}

async function loadStatus() {
  setBusy(true);
  message("");
  try {
    showStatus(await invoke("vault_status"));
  } catch (error) {
    ready = false;
    setBusy(false);
    $("status-badge").textContent = "Unavailable";
    $("vault-description").textContent = "Could not read the vault configuration.";
    $("retry").hidden = false;
    message(String(error), true);
  }
}

$("initialize").addEventListener("click", async () => {
  setBusy(true);
  message("");
  try {
    showStatus(await invoke("initialize_vault"));
    message("Vault initialized. Back up your configuration before relying on it.");
  } catch (error) {
    message(String(error), true);
    setBusy(false);
  }
});

$("derive-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!ready || busy) return;
  clearResult();
  message("");
  setBusy(true);
  const identifier = $("identifier").value;
  let secret = $("secret").value;
  $("secret").value = "";
  try {
    const request = invoke("derive_password", { secret, identifier });
    secret = "";
    const password = await request;
    $("password").value = password;
    $("result").hidden = false;
    message("Password derived.");
  } catch (error) {
    message(String(error), true);
  } finally {
    secret = "";
    setBusy(false);
  }
});

$("select").addEventListener("click", () => {
  $("password").focus();
  $("password").select();
});
$("select-file").addEventListener("click", () => $("archive-file").click());
$("archive-file").addEventListener("change", () => {
  const file = $("archive-file").files[0];
  if (!file) return;
  $("identifier").value = file.name;
  $("archive-file").value = "";
  clearResult();
  message("");
});
$("clear").addEventListener("click", clearResult);
$("identifier").addEventListener("input", clearResult);
$("secret").addEventListener("input", clearResult);
$("retry").addEventListener("click", loadStatus);
loadStatus();
