const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { test } = require("node:test");
const vm = require("node:vm");
const path = require("node:path");

function setup(invoke) {
  const elements = new Map();
  const document = {
    getElementById(id) {
      if (!elements.has(id)) {
        elements.set(id, {
          value: "",
          textContent: "",
          hidden: false,
          disabled: false,
          classList: { toggle() {} },
          addEventListener(name, callback) { this[name] = callback; },
          focus() {},
          select() {},
        });
      }
      return elements.get(id);
    },
  };
  const source = readFileSync(path.join(__dirname, "../ui/main.js"), "utf8");
  vm.runInNewContext(source, { window: { __TAURI__: { core: { invoke } } }, document });
  return document;
}

test("derivation clears the secret immediately and displays the result", async () => {
  let resolveDerivation;
  const pending = new Promise((resolve) => { resolveDerivation = resolve; });
  const calls = [];
  const document = setup((name, args) => {
    calls.push({ name, args });
    if (name === "vault_status") {
      return Promise.resolve({ initialized: true, path: "/config", fingerprint: "123", version: "0.1" });
    }
    return pending;
  });
  await new Promise(setImmediate);
  const secret = document.getElementById("secret");
  secret.value = "a master secret that is long enough for testing";
  document.getElementById("identifier").value = "photos";
  const submitted = document.getElementById("derive-form").submit({ preventDefault() {} });
  assert.equal(secret.value, "");
  assert.equal(document.getElementById("derive").disabled, true);
  assert.equal(document.getElementById("identifier").disabled, true);
  assert.equal(document.getElementById("select-file").disabled, true);
  assert.equal(calls[1].args.identifier, "photos");
  resolveDerivation("derived-password");
  await submitted;
  assert.equal(document.getElementById("password").value, "derived-password");
  assert.equal(document.getElementById("result").hidden, false);
  document.getElementById("identifier").input();
  assert.equal(document.getElementById("password").value, "");
  assert.equal(document.getElementById("result").hidden, true);
});

test("selecting a file uses its exact name and clears a previous result", async () => {
  const calls = [];
  const document = setup((name, args) => {
    calls.push({ name, args });
    return Promise.resolve(name === "vault_status"
      ? { initialized: true, path: "/config", fingerprint: "123", version: "0.1" }
      : "derived-password");
  });
  await new Promise(setImmediate);
  const fileInput = document.getElementById("archive-file");
  let pickerOpened = false;
  fileInput.click = () => { pickerOpened = true; };
  document.getElementById("select-file").click();
  assert.equal(pickerOpened, true);

  document.getElementById("password").value = "old-password";
  document.getElementById("result").hidden = false;
  fileInput.files = [{ name: "Family Photos.7z" }];
  fileInput.value = "selected";
  fileInput.change();
  assert.equal(document.getElementById("identifier").value, "Family Photos.7z");
  assert.equal(document.getElementById("password").value, "");
  assert.equal(document.getElementById("result").hidden, true);
  assert.equal(fileInput.value, "");

  fileInput.files = [];
  fileInput.change();
  assert.equal(document.getElementById("identifier").value, "Family Photos.7z");
  assert.equal(calls.length, 1);
  document.getElementById("secret").value = "a master secret that is long enough for testing";
  await document.getElementById("derive-form").submit({ preventDefault() {} });
  assert.equal(calls[1].args.identifier, "Family Photos.7z");
  assert.deepEqual(Object.keys(calls[1].args).sort(), ["identifier", "secret"]);
});

test("configuration errors remain visible and can be retried", async () => {
  let attempts = 0;
  const document = setup(() => {
    attempts += 1;
    return attempts === 1
      ? Promise.reject("Invalid configuration")
      : Promise.resolve({ initialized: false, path: "/config", fingerprint: null, version: "0.1" });
  });
  await new Promise(setImmediate);
  assert.equal(document.getElementById("message").textContent, "Invalid configuration");
  assert.equal(document.getElementById("retry").hidden, false);
  await document.getElementById("retry").click();
  assert.equal(document.getElementById("initialize").hidden, false);
  assert.equal(document.getElementById("retry").hidden, true);
});
