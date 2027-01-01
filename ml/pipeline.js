// Browser ES module port of PhishGuard URL scanning pipeline.
// Reused core logic from abhijithvpillai2004/phishguard with added signal breakdowns.
import * as tk from "./tokenize.js";
import * as model from "./model.js";
import POPULAR from "./popular.js";

export const MAX_URLS = 20;
const TRAIL = ".,;:!?'\"]}>";
const URL_RE = /https?:\/\/[^\s<>"'`\\]+/gi;
const WWW_RE = /(?<![\w/.@-])www\.[^\s<>"'`\\]+/gi;
const DEFANGED_RE = /(?<![\w/.@\]-])[a-z0-9-]+(?:\[\.\][a-z0-9-]+)+(?:\/[^\s<>"'`\\]*)?/gi;
const BARE_LINE_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?::\d{1,5})?(?:[/?#][^\s<>"'`\\]*)?$/i;
const INLINE_BARE_RE =
  /(?<![\w/.@\]-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:co\.uk|co\.in|org\.uk|gov\.in|com\.au|com\.br|co\.jp|github\.io|netlify\.app|vercel\.app|pages\.dev|web\.app|firebaseapp\.com|com|org|net|edu|gov|io|ai|co|in|uk|us|ca|de|fr|jp|au|dev|app|me|tv|so|info|biz|tech|online|site|store|cloud|shop|live|xyz|top|tk|ml|ga|cf|gq|click|monster|example|invalid)(?::\d{1,5})?(?:[/?#][^\s<>"'`\\]*)?(?![\w-]|\.[a-z])/gi;
const FILE_EXT_RE = /\.(?:txt|pdf|docx?|xlsx?|pptx?|png|jpe?g|gif|svg|webp|mp[34]|wav|csv|json|xml|ya?ml|md|html?|css|m?js|ts|py|java|exe|dmg|rar|tar|gz|7z|log|env|ini|conf|sql|bin|tmp)$/i;

export function refang(text) {
  return String(text)
    .replace(/hxxp/gi, "http")
    .replace(/\[:?\/\/\]|\[:\]\/\//g, "://")
    .replace(/\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)/gi, ".");
}

function clean(u) {
  u = u.trim();
  while (u && TRAIL.includes(u[u.length - 1])) u = u.slice(0, -1);
  const count = (s, ch) => s.split(ch).length - 1;
  while (u.endsWith(")") && count(u, ")") > count(u, "(")) u = u.slice(0, -1);
  return u;
}

export function extractUrls(text, maxUrls = MAX_URLS) {
  const input = String(text || "");
  const raw = refang(input);
  const found = [];
  const rawSpans = [];
  const overlapsRaw = (start, end) => rawSpans.some(([s, e]) => start < e && end > s);

  for (const m of raw.matchAll(URL_RE)) {
    rawSpans.push([m.index, m.index + m[0].length]);
    found.push([m.index, m[0]]);
  }
  for (const m of raw.matchAll(WWW_RE)) {
    const end = m.index + m[0].length;
    if (!overlapsRaw(m.index, end)) {
      rawSpans.push([m.index, end]);
      found.push([m.index, "https://" + m[0]]);
    }
  }
  for (const m of input.matchAll(DEFANGED_RE)) found.push([m.index, "https://" + refang(m[0])]);
  // Match bare domains typed inside sentences for known real web/phishing TLDs,
  // skipping URLs already matched above, email addresses, and non-web filenames.
  for (const m of raw.matchAll(INLINE_BARE_RE)) {
    const end = m.index + m[0].length;
    if (!overlapsRaw(m.index, end)) {
      rawSpans.push([m.index, end]);
      found.push([m.index, "https://" + m[0]]);
    }
  }
  // Also accept any standalone bare domain (one per line, e.g. unusual TLDs like "foo.museum")
  // without risking false positives on prose words or filenames inside pasted emails.
  let offset = 0;
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = clean(line);
    if (
      trimmed &&
      !/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) &&
      !/^www\./i.test(trimmed) &&
      BARE_LINE_RE.test(trimmed)
    ) {
      const hostOnly = trimmed.split(/[/?#:]/)[0];
      const hasPathOrPort = /[/?#:]/.test(trimmed);
      if (hasPathOrPort || !FILE_EXT_RE.test(hostOnly)) {
        found.push([offset + line.indexOf(trimmed), "https://" + trimmed]);
      }
    }
    offset += line.length + 1;
  }
  found.sort((a, b) => a[0] - b[0]);
  const seen = new Set();
  const urls = [];
  for (const [, raw0] of found) {
    const u = clean(raw0);
    const key = u.toLowerCase().replace(/\/+$/, "");
    if (u.length > 8 && !seen.has(key)) {
      seen.add(key);
      urls.push(u);
    }
  }
  return urls.slice(0, maxUrls);
}

function editDistance(a, b, cap = 3) {
  if (Math.abs(a.length - b.length) > cap) return cap + 1;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) {
      cur.push(
        Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] !== b[j - 1] ? 1 : 0))
      );
    }
    prev = cur;
  }
  return prev[prev.length - 1];
}

function parseUrl(url) {
  const s = url.includes("://") ? url.slice(url.indexOf("://") + 3) : url;
  const p = tk.split(s);
  const host = tk.hostname(p.netloc);
  const frag = s.includes("#") && s.slice(s.indexOf("#") + 1).length > 0;
  const bare = (p.path === "" || p.path === "/") && !p.query && !frag;
  return { netloc: p.netloc, host, bare, path: p.path, query: p.query };
}

export class Pipeline {
  constructor(opts = {}) {
    this.scorer = opts.scorer || model.scoreSync;
    this.threshold = opts.threshold !== undefined ? opts.threshold : model.getThreshold();
    this.allow = new Set(POPULAR);
    this.userAllow = new Set((opts.allow || []).map((d) => String(d).toLowerCase()));
    this.block = new Set((opts.block || []).map((d) => String(d).toLowerCase()));
    this.brands = [];
    for (const d of POPULAR) {
      const lab = d.split(".")[0];
      if (lab.length >= 6 && !this.brands.includes(lab)) this.brands.push(lab);
      if (this.brands.length >= 1000) break;
    }
  }

  lookalike(rd) {
    const label = rd.split(".")[0];
    const tokens = label.split(/[-_.]/).filter(Boolean);
    for (const b of this.brands) {
      if (label === b) continue;
      if (label.includes(b)) return `contains the brand name '${b}' but is not ${b}`;
      for (const t of tokens) {
        if (t.length < 5) continue;
        const limit = b.length >= 8 ? 2 : 1;
        if (t !== b && editDistance(t, b, limit) <= limit) {
          return `looks like the brand '${b}' (misspelling)`;
        }
      }
    }
    return null;
  }

  explainSignals(url, parsed, rd) {
    const signals = [];
    if (/^http:\/\//i.test(url)) signals.push("unencrypted HTTP scheme");
    if (parsed.netloc.includes("@")) signals.push("user@host authority spoofing");
    if (parsed.host.includes("xn--")) signals.push("punycode/IDN homoglyph encoding");
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.host)) signals.push("raw IPv4 address host");
    if (url.length > 75) signals.push(`long URL (${url.length} chars)`);
    if (/(login|verify|secure|account|update|signin|password|wallet|bank|otp|prize|claim)/i.test(parsed.path + "?" + parsed.query)) {
      signals.push("credential/urgency keywords in path or query");
    }
    if (/\.(tk|ml|ga|cf|gq|zip|mov|top|xyz|click|monster)$/i.test(rd)) {
      signals.push(`high-abuse TLD on ${rd}`);
    }
    const subCount = parsed.host.split(".").length - rd.split(".").length;
    if (subCount >= 2) signals.push(`deep subdomain nesting (${subCount} levels)`);
    return signals;
  }

  check(url) {
    const parsed = parseUrl(url);
    const { netloc, host, bare } = parsed;
    const rd = tk.registeredDomain(url);
    const signals = this.explainSignals(url, parsed, rd);
    const res = {
      url,
      host,
      registeredDomain: rd,
      verdict: "",
      reason: "",
      score: null,
      threshold: Math.round(this.threshold * 10000) / 10000,
      signals,
      tokens: tk.wordTokens(url).slice(0, 16),
    };

    if (this.block.has(rd)) {
      res.verdict = "blocked";
      res.reason = `${rd} is on your block list`;
      return res;
    }
    if (this.userAllow.has(rd)) {
      res.verdict = "allowed";
      res.reason = `${rd} is on your allow list`;
      return res;
    }
    if (netloc.includes("@")) {
      res.verdict = "suspicious";
      res.reason = "user@host trick: the real host is after the @";
      return res;
    }
    if (host.includes("xn--")) {
      res.verdict = "suspicious";
      res.reason = "punycode host (possible look-alike characters)";
      return res;
    }

    const popular = this.allow.has(rd);
    if (bare) {
      if (popular) {
        res.verdict = "safe";
        res.reason = `bare link on popular domain ${rd}`;
        return res;
      }
      const look = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) ? null : this.lookalike(rd);
      if (look) {
        res.verdict = "suspicious";
        res.reason = look;
      } else {
        res.verdict = "unverified";
        res.reason = "bare link on an unknown domain; the model cannot judge it, check domain age/reputation";
      }
      return res;
    }

    const s = this.scorer(url);
    res.score = Math.round(s * 10000) / 10000;
    if (s >= this.threshold && popular) {
      res.verdict = "unverified";
      res.score = null;
      res.reason = `${rd} is a well-known site. Shared links on trusted sites can still be abused, so check who sent it.`;
    } else if (s >= this.threshold) {
      res.verdict = "likely_phishing";
      res.reason = `model score ${s.toFixed(2)} >= ${this.threshold.toFixed(2)}`;
    } else {
      const look = popular ? null : this.lookalike(rd);
      if (look) {
        res.verdict = "suspicious";
        res.reason = `${look} (model score ${s.toFixed(2)} is low)`;
      } else {
        res.verdict = "ok";
        res.reason = `model score ${s.toFixed(2)}`;
      }
    }
    return res;
  }

  scan(text, maxUrls = MAX_URLS) {
    return extractUrls(text, maxUrls).map((u) => this.check(u));
  }
}
