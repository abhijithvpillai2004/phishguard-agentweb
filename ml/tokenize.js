// Browser ES module port of PhishGuard tokenizer (reused from abhijithvpillai2004/phishguard).
export const CHAR_MAXLEN = 200;
export const WORD_MAXLEN = 64;

const MULTI = new Set(
  "co.uk org.uk gov.uk ac.uk com.au org.au gov.au edu.au net.au co.nz org.nz govt.nz co.za org.za gov.za co.in net.in org.in gov.in com.br gov.br co.jp or.jp ne.jp go.jp com.cn gov.cn com.mx com.tr com.ar com.sg com.hk com.tw co.kr co.id com.pk com.ng com.eg co.il com.ua".split(" ")
);
const PRIVATE = new Set(
  "web.app firebaseapp.com repl.co replit.dev weeblysite.com ipfs.io github.io netlify.app vercel.app pages.dev herokuapp.com blogspot.com wixsite.com glitch.me 000webhostapp.com ngrok.io appspot.com".split(" ")
);
const GENERIC = new Set(
  "co com org net gov edu ac or ne go gob gouv mil nic sch govt ltd plc gv web info biz int".split(" ")
);

const TOKEN_RE = /[a-z]+|\p{Nd}+|[^a-z\p{Nd}\s]/gu;
const IP_RE = /^\d{1,3}(\.\d{1,3}){3}$/;

export function normalize(url) {
  let u = String(url).trim().toLowerCase();
  u = u.replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
  u = u.replace(/^www\d*\./, "");
  return u;
}

export function split(s) {
  s = s.replace(/[\t\r\n]/g, "");
  let rest = s;
  let end = rest.length;
  for (const ch of ["/", "?", "#"]) {
    const i = rest.indexOf(ch);
    if (i >= 0 && i < end) end = i;
  }
  const netloc = rest.slice(0, end);
  rest = rest.slice(end);
  const h = rest.indexOf("#");
  if (h >= 0) rest = rest.slice(0, h);
  const q = rest.indexOf("?");
  let query = "";
  if (q >= 0) {
    query = rest.slice(q + 1);
    rest = rest.slice(0, q);
  }
  return { netloc, path: rest, query };
}

export function hostname(netloc) {
  const info = netloc.slice(netloc.lastIndexOf("@") + 1);
  if (info.startsWith("[") && info.includes("]")) return info.slice(1, info.indexOf("]")).toLowerCase();
  const c = info.indexOf(":");
  return (c >= 0 ? info.slice(0, c) : info).toLowerCase();
}

export function registeredDomain(url) {
  const host = hostname(split(normalize(url)).netloc);
  if (IP_RE.test(host)) return host;
  const parts = host.split(".");
  const last2 = parts.slice(-2).join(".");
  if (parts.length >= 3 && (MULTI.has(last2) || PRIVATE.has(last2))) return parts.slice(-3).join(".");
  if (parts.length >= 4 && PRIVATE.has(parts.slice(-3).join("."))) return parts.slice(-4).join(".");
  if (parts.length >= 3 && parts[parts.length - 1].length === 2 && GENERIC.has(parts[parts.length - 2])) {
    return parts.slice(-3).join(".");
  }
  return parts.length >= 2 ? last2 : host;
}

const findall = (s) => s.match(TOKEN_RE) || [];

function hostTokens(url, netloc) {
  const domain = registeredDomain(url);
  const start = netloc.lastIndexOf("@") + 1;
  const pos = domain ? netloc.lastIndexOf(domain) : -1;
  if (pos < start || pos < 0) return findall(netloc);
  let name;
  let mark;
  if (IP_RE.test(domain)) {
    name = domain;
    mark = "<ip>";
  } else {
    name = domain.split(".")[0];
    mark = "<dom>";
  }
  return findall(netloc.slice(0, pos)).concat([mark], findall(netloc.slice(pos + name.length)));
}

export function charTokens(url) {
  return Array.from(normalize(url)).slice(0, CHAR_MAXLEN);
}

export function wordTokens(url) {
  const n = normalize(url);
  const p = split(n);
  let toks = ["<host>"].concat(hostTokens(url, p.netloc));
  toks = toks.concat(["<path>"], findall(p.path));
  if (p.query) toks = toks.concat(["<query>"], findall(p.query));
  return toks.slice(0, WORD_MAXLEN);
}

export function encode(tokens, vocab, maxlen) {
  const out = new Int32Array(maxlen);
  const n = Math.min(tokens.length, maxlen);
  for (let i = 0; i < n; i++) {
    const v = vocab[tokens[i]];
    out[i] = v === undefined ? 1 : v;
  }
  return out;
}
