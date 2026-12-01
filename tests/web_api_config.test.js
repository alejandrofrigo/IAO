"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const source = fs.readFileSync("web/api-config.js", "utf8");

function load(configuredOrigin) {
  const window = { IAO_API_BASE_URL: configuredOrigin };
  vm.runInNewContext(source, { window, URL });
  return window;
}

test("missing API origin fails closed", () => {
  const window = load("");
  assert.equal(window.IAO_API_BASE, "");
  assert.throws(() => window.iaoApiUrl("/health/live"),
    { message: "IAO_API_ENDPOINT_NOT_CONFIGURED" });
});

test("accepts HTTPS origin and resolves relative API paths", () => {
  const window = load("https://api.example.test/");
  assert.equal(window.IAO_API_BASE, "https://api.example.test");
  assert.equal(window.iaoApiUrl("/health/live"),
    "https://api.example.test/health/live");
});

test("rejects insecure, credentialed, and path-bearing origins", () => {
  for (const origin of [
    "http://api.example.test",
    "https://user:pass@api.example.test",
    "https://api.example.test/private",
    "https://api.example.test/?token=secret",
  ]) {
    const window = load(origin);
    assert.equal(window.IAO_API_BASE, "");
    assert.throws(() => window.iaoApiUrl("/health/live"),
      { message: "IAO_API_ENDPOINT_NOT_CONFIGURED" });
  }
});

test("rejects absolute and protocol-relative request paths", () => {
  const window = load("https://api.example.test");
  assert.throws(() => window.iaoApiUrl("https://attacker.example/path"),
    { message: "IAO_API_PATH_INVALID" });
  assert.throws(() => window.iaoApiUrl("//attacker.example/path"),
    { message: "IAO_API_PATH_INVALID" });
  assert.throws(() => window.iaoApiUrl("\\\\attacker.example/path"),
    { message: "IAO_API_PATH_INVALID" });
});
