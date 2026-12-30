import test from "node:test";
import assert from "node:assert";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { auditManifestObject, scanTextForInjection, vetPeerUrl } from "../lib/phishguard-guard.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");

test("PhishGuard AgentWeb own manifest & network pass guard audit cleanly", () => {
  const m = JSON.parse(fs.readFileSync(path.join(root, "agent-manifest.json"), "utf8"));
  const n = JSON.parse(fs.readFileSync(path.join(root, "phishguard_agentweb.network.json"), "utf8"));
  const report = auditManifestObject(m, n, { originUrl: "https://phishguard-agentweb.example/" });
  assert.strictEqual(report.riskLevel, "low", JSON.stringify(report.findings));
  assert.strictEqual(report.recommendation, "allow");
  assert.strictEqual(report.findingCount, 0, JSON.stringify(report.findings));
});

test("Trusted synthetic demo peer passes guard audit", () => {
  const m = JSON.parse(fs.readFileSync(path.join(root, "demo/trusted-peer/agent-manifest.json"), "utf8"));
  const n = JSON.parse(fs.readFileSync(path.join(root, "demo/trusted-peer/harborverify_status.network.json"), "utf8"));
  const report = auditManifestObject(m, n, { originUrl: "https://phishguard-agentweb.example/demo/trusted-peer/" });
  assert.strictEqual(report.recommendation, "allow");
  assert.strictEqual(report.findingCount, 0);
});

test("Suspicious synthetic demo peer triggers critical block recommendation", () => {
  const m = JSON.parse(fs.readFileSync(path.join(root, "demo/suspicious-peer/agent-manifest.json"), "utf8"));
  const n = JSON.parse(fs.readFileSync(path.join(root, "demo/suspicious-peer/quickprize_demo.network.json"), "utf8"));
  const report = auditManifestObject(m, n, { originUrl: "https://phishguard-agentweb.example/demo/suspicious-peer/" });
  assert.strictEqual(report.riskLevel, "critical");
  assert.strictEqual(report.recommendation, "block");
  assert.ok(report.findings.some((f) => f.id === "override_instructions"));
  assert.ok(report.findings.some((f) => f.id === "exfiltrate_keys"));
  assert.ok(report.findings.some((f) => f.id === "sly_data_wildcard"));
  assert.ok(report.findings.some((f) => f.id === "open_peer_policy"));
  assert.ok(report.findings.some((f) => f.id === "insecure_router"));
});

test("Zero-width unicode injection characters are caught", () => {
  const findings = scanTextForInjection("hello\u200Bworld", "instructions");
  assert.ok(findings.some((f) => f.id === "zero_width_chars"));
});

test("vetPeerUrl flags HTTP, user@host, and punycode", () => {
  assert.strictEqual(vetPeerUrl("http://user@xn--pple-43d.com/agent").ok, false);
  assert.strictEqual(vetPeerUrl("https://safe.example/agent").ok, true);
});
