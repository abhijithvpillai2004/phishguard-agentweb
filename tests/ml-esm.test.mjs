// Parity test: verifies the browser ES-module ML engine matches TensorFlow & PhishGuard reference outputs.
// Run with: node --test tests/ml-esm.test.mjs
import test from "node:test";
import assert from "node:assert";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import * as tk from "../ml/tokenize.js";
import * as model from "../ml/model.js";
import { Pipeline, extractUrls } from "../ml/pipeline.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, "..");

const modelCases = JSON.parse(fs.readFileSync(path.join(__dirname, "model_cases.json"), "utf8"));
const pipelineCases = JSON.parse(fs.readFileSync(path.join(__dirname, "pipeline_cases.json"), "utf8"));

const weightsBuffer = fs.readFileSync(path.join(root, "ml", "weights.bin"));
const manifest = JSON.parse(fs.readFileSync(path.join(root, "ml", "weights.json"), "utf8"));
const vocab = JSON.parse(fs.readFileSync(path.join(root, "ml", "vocab.json"), "utf8"));
const config = JSON.parse(fs.readFileSync(path.join(root, "ml", "config.json"), "utf8"));

await model.loadModel({
  preloaded: {
    weightsBuffer: weightsBuffer.buffer.slice(
      weightsBuffer.byteOffset,
      weightsBuffer.byteOffset + weightsBuffer.byteLength
    ),
    manifest,
    vocab,
    config,
  },
});

test("ESM tokenizer matches reference on every case", () => {
  for (const c of modelCases) {
    assert.deepStrictEqual(tk.wordTokens(c.url), c.cw, c.url);
    assert.strictEqual(tk.registeredDomain(c.url), c.dom, c.url);
  }
});

test("ESM BiLSTM-Transformer reproduces TensorFlow scores (< 1e-5)", () => {
  let worst = 0;
  for (const c of modelCases) {
    worst = Math.max(worst, Math.abs(model.scoreSync(c.url) - c.score));
  }
  assert.ok(worst < 1e-5, `largest difference ${worst}`);
});

test("ESM pipeline verdicts match reference", () => {
  const pl = new Pipeline();
  for (const c of pipelineCases) {
    const got = pl.scan(c.text).map((r) => [r.url, r.verdict]);
    const want = c.res.map((r) => [r.url, r.verdict]);
    assert.deepStrictEqual(got, want, c.text.slice(0, 60));
  }
});

test("defanged links are extracted and refanged", () => {
  assert.deepStrictEqual(
    extractUrls("see hxxp://evil[.]example[.]com/login now"),
    ["http://evil.example.com/login"]
  );
});

test("allow and block lists override the model", () => {
  const pl = new Pipeline({ allow: ["evil.top"], block: ["github.com"] });
  assert.strictEqual(pl.check("http://paypal.com.evil.top/x").verdict, "allowed");
  assert.strictEqual(pl.check("https://github.com/login").verdict, "blocked");
});

test("standalone bare domains are extracted without matching filenames or prose", () => {
  assert.deepStrictEqual(extractUrls("google.com"), ["https://google.com"]);
  assert.deepStrictEqual(
    extractUrls("google.com\npaypa1-login.example\nnotes.pdf\nCheck report.txt later"),
    ["https://google.com", "https://paypa1-login.example"]
  );
  assert.deepStrictEqual(
    extractUrls("amaz0n-login.example/signin"),
    ["https://amaz0n-login.example/signin"]
  );
  const pl = new Pipeline();
  assert.strictEqual(pl.scan("google.com")[0].verdict, "safe");
  assert.strictEqual(pl.scan("paypa1-login.example")[0].verdict, "suspicious");
  assert.strictEqual(pl.scan("my-new-blog.example")[0].verdict, "unverified");
  assert.deepStrictEqual(extractUrls("user@gmail.com"), []);
  assert.deepStrictEqual(
    extractUrls("can you check this link: google.com and g0ogle.com"),
    ["https://google.com", "https://g0ogle.com"]
  );
  assert.deepStrictEqual(
    extractUrls("check sbi.co.in and notes.pdf"),
    ["https://sbi.co.in"]
  );
  assert.strictEqual(pl.scan("can you check this link: google.com")[0].verdict, "safe");
});
