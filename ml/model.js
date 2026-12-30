// Browser ES module port of PhishGuard v6 BiLSTM-Transformer URL classifier.
// Reused inference logic & trained weights from abhijithvpillai2004/phishguard;
// adapted to lazy-load raw Float32 weights.bin with zero Node.js dependencies.
import * as tk from "./tokenize.js";

let cache = null;
let loadingPromise = null;

function defaultBaseUrl() {
  return new URL("./", import.meta.url).href;
}

export async function loadModel(options = {}) {
  if (cache) return cache;
  if (loadingPromise) return loadingPromise;

  loadingPromise = (async () => {
    const baseUrl = (options.baseUrl || defaultBaseUrl()).replace(/\/?$/, "/");
    const fetchImpl = options.fetchImpl || globalThis.fetch;
    if (options.preloaded) {
      const { weightsBuffer, manifest, vocab, config } = options.preloaded;
      cache = buildCache(weightsBuffer, manifest, vocab, config);
      return cache;
    }

    const [weightsRes, manifestRes, vocabRes, cfgRes] = await Promise.all([
      fetchImpl(baseUrl + "weights.bin"),
      fetchImpl(baseUrl + "weights.json"),
      fetchImpl(baseUrl + "vocab.json"),
      fetchImpl(baseUrl + "config.json"),
    ]);

    if (!weightsRes.ok || !manifestRes.ok || !vocabRes.ok || !cfgRes.ok) {
      throw new Error("Could not load PhishGuard ML model assets.");
    }

    const [weightsBuffer, manifest, vocab, config] = await Promise.all([
      weightsRes.arrayBuffer(),
      manifestRes.json(),
      vocabRes.json(),
      cfgRes.json(),
    ]);

    cache = buildCache(weightsBuffer, manifest, vocab, config);
    return cache;
  })();

  try {
    return await loadingPromise;
  } catch (err) {
    loadingPromise = null;
    throw err;
  }
}

function buildCache(weightsBuffer, manifest, vocabJson, cfgJson) {
  const aligned = weightsBuffer.byteOffset
    ? weightsBuffer.slice(0)
    : weightsBuffer;
  const all = new Float32Array(aligned);
  const W = {};
  for (const [k, m] of Object.entries(manifest)) {
    const n = m.shape.reduce((a, b) => a * b, 1);
    W[k] = all.subarray(m.offset, m.offset + n);
  }
  return {
    W,
    charVocab: vocabJson.char,
    wordVocab: vocabJson.word,
    threshold: cfgJson.threshold,
    charMaxlen: cfgJson.char_maxlen || tk.CHAR_MAXLEN,
    wordMaxlen: cfgJson.word_maxlen || tk.WORD_MAXLEN,
    bytes: aligned.byteLength,
  };
}

export function isModelLoaded() {
  return cache !== null;
}

const sig = (x) => 1 / (1 + Math.exp(-x));

function lstm(x, T, inp, Wk, U, b, units, reverse) {
  const g4 = units * 4;
  const out = new Float32Array(T * units);
  const h = new Float32Array(units);
  const c = new Float32Array(units);
  const z = new Float32Array(g4);
  for (let s = 0; s < T; s++) {
    const t = reverse ? T - 1 - s : s;
    z.set(b);
    const xo = t * inp;
    for (let i = 0; i < inp; i++) {
      const v = x[xo + i];
      if (v === 0) continue;
      const ro = i * g4;
      for (let j = 0; j < g4; j++) z[j] += v * Wk[ro + j];
    }
    for (let i = 0; i < units; i++) {
      const v = h[i];
      if (v === 0) continue;
      const ro = i * g4;
      for (let j = 0; j < g4; j++) z[j] += v * U[ro + j];
    }
    for (let j = 0; j < units; j++) {
      const ig = sig(z[j]);
      const fg = sig(z[units + j]);
      const gg = Math.tanh(z[2 * units + j]);
      const og = sig(z[3 * units + j]);
      c[j] = fg * c[j] + ig * gg;
      h[j] = og * Math.tanh(c[j]);
    }
    out.set(h, t * units);
  }
  return out;
}

function dense(x, T, inp, K, b, outd, relu) {
  const y = new Float32Array(T * outd);
  for (let t = 0; t < T; t++) {
    const yo = t * outd;
    for (let j = 0; j < outd; j++) y[yo + j] = b[j];
    for (let i = 0; i < inp; i++) {
      const v = x[t * inp + i];
      if (v === 0) continue;
      const ro = i * outd;
      for (let j = 0; j < outd; j++) y[yo + j] += v * K[ro + j];
    }
    if (relu) {
      for (let j = 0; j < outd; j++) {
        if (y[yo + j] < 0) y[yo + j] = 0;
      }
    }
  }
  return y;
}

function layernorm(x, T, d, g, b) {
  const y = new Float32Array(T * d);
  for (let t = 0; t < T; t++) {
    let m = 0;
    for (let i = 0; i < d; i++) m += x[t * d + i];
    m /= d;
    let v = 0;
    for (let i = 0; i < d; i++) {
      const q = x[t * d + i] - m;
      v += q * q;
    }
    v /= d;
    const inv = 1 / Math.sqrt(v + 1e-6);
    for (let i = 0; i < d; i++) {
      y[t * d + i] = (x[t * d + i] - m) * inv * g[i] + b[i];
    }
  }
  return y;
}

function mha(x, T, W, p) {
  const D = 64;
  const H = 4;
  const K = 16;
  const HK = 64;
  const q = dense(x, T, D, W[p + "q_k"], W[p + "q_b"], HK, false);
  const k = dense(x, T, D, W[p + "k_k"], W[p + "k_b"], HK, false);
  const v = dense(x, T, D, W[p + "v_k"], W[p + "v_b"], HK, false);
  const ctx = new Float32Array(T * HK);
  const sc = new Float32Array(T);
  const scale = 1 / Math.sqrt(K);
  for (let h = 0; h < H; h++) {
    for (let t = 0; t < T; t++) {
      let mx = -Infinity;
      for (let s = 0; s < T; s++) {
        let a = 0;
        for (let i = 0; i < K; i++) {
          a += q[t * HK + h * K + i] * k[s * HK + h * K + i];
        }
        a *= scale;
        sc[s] = a;
        if (a > mx) mx = a;
      }
      let sum = 0;
      for (let s = 0; s < T; s++) {
        sc[s] = Math.exp(sc[s] - mx);
        sum += sc[s];
      }
      for (let s = 0; s < T; s++) {
        const w = sc[s] / sum;
        for (let i = 0; i < K; i++) {
          ctx[t * HK + h * K + i] += w * v[s * HK + h * K + i];
        }
      }
    }
  }
  return dense(ctx, T, HK, W[p + "o_k"], W[p + "o_b"], D, false);
}

function block(x, T, W, p) {
  const D = 64;
  const a = mha(x, T, W, p + "mha.");
  const r1 = new Float32Array(T * D);
  for (let i = 0; i < r1.length; i++) r1[i] = x[i] + a[i];
  const y = layernorm(r1, T, D, W[p + "ln1.0"], W[p + "ln1.1"]);
  const f = dense(
    dense(y, T, D, W[p + "d1.0"], W[p + "d1.1"], 128, true),
    T,
    128,
    W[p + "d2.0"],
    W[p + "d2.1"],
    D,
    false
  );
  const r2 = new Float32Array(T * D);
  for (let i = 0; i < r2.length; i++) r2[i] = y[i] + f[i];
  return layernorm(r2, T, D, W[p + "ln2.0"], W[p + "ln2.1"]);
}

export function forward(W, chars, words) {
  const TC = chars.length;
  const TW = words.length;
  const D = 64;

  // Character BiLSTM stream
  const c = new Float32Array(TC * D);
  for (let t = 0; t < TC; t++) {
    c.set(W.char_emb.subarray(chars[t] * D, chars[t] * D + D), t * D);
  }
  const f1 = lstm(c, TC, 64, W["bi1.f.W"], W["bi1.f.U"], W["bi1.f.b"], 64, false);
  const r1 = lstm(c, TC, 64, W["bi1.b.W"], W["bi1.b.U"], W["bi1.b.b"], 64, true);
  const c1 = new Float32Array(TC * 128);
  for (let t = 0; t < TC; t++) {
    c1.set(f1.subarray(t * 64, t * 64 + 64), t * 128);
    c1.set(r1.subarray(t * 64, t * 64 + 64), t * 128 + 64);
  }
  const f2 = lstm(c1, TC, 128, W["bi2.f.W"], W["bi2.f.U"], W["bi2.f.b"], 64, false);
  const r2 = lstm(c1, TC, 128, W["bi2.b.W"], W["bi2.b.U"], W["bi2.b.b"], 64, true);
  const cvec = new Float32Array(128);
  cvec.set(f2.subarray((TC - 1) * 64, TC * 64), 0);
  cvec.set(r2.subarray(0, 64), 64);

  // Word Transformer stream
  let w = new Float32Array(TW * D);
  for (let t = 0; t < TW; t++) {
    for (let i = 0; i < D; i++) {
      w[t * D + i] = W.word_emb[words[t] * D + i] + W.pos_emb[t * D + i];
    }
  }
  w = block(w, TW, W, "blk1.");
  w = block(w, TW, W, "blk2.");
  const wvec = new Float32Array(D);
  for (let t = 0; t < TW; t++) {
    for (let i = 0; i < D; i++) wvec[i] += w[t * D + i] / TW;
  }

  const x = new Float32Array(192);
  x.set(cvec, 0);
  x.set(wvec, 128);
  const h = dense(x, 1, 192, W["fc.0"], W["fc.1"], 64, true);
  const o = dense(h, 1, 64, W["out.0"], W["out.1"], 1, false);
  return sig(o[0]);
}

export function scoreSync(url) {
  if (!cache) {
    throw new Error("PhishGuard model not loaded yet. Call loadModel() first.");
  }
  const chars = tk.encode(tk.charTokens(url), cache.charVocab, cache.charMaxlen);
  const words = tk.encode(tk.wordTokens(url), cache.wordVocab, cache.wordMaxlen);
  return forward(cache.W, chars, words);
}

export async function score(url) {
  await loadModel();
  return scoreSync(url);
}

export function getThreshold() {
  return cache ? cache.threshold : 0.4150308668613434;
}

export function getModelInfo() {
  return {
    architecture: "Hybrid BiLSTM (2-layer char stream) + Transformer (2-block, 4-head word stream)",
    threshold: getThreshold(),
    charMaxlen: cache ? cache.charMaxlen : tk.CHAR_MAXLEN,
    wordMaxlen: cache ? cache.wordMaxlen : tk.WORD_MAXLEN,
    loaded: cache !== null,
    weightsBytes: cache ? cache.bytes : 5454596,
    runtime: "Pure JavaScript (in-browser, zero backend)",
  };
}
