// Browser-local security store for watchlist, scan history, manifest audits, and demo peers.
// All state stays inside the visitor's browser (no backend, zero data leaves the device).
const STORAGE_KEY = "phishguard_agentweb_state_v1";

const DEFAULT_DEMO_PEERS = [
  {
    id: "trusted_peer",
    label: "HarborVerify Status Directory (Synthetic · Trusted Demo)",
    path: "./demo/trusted-peer/",
    network: "harborverify_status",
    expectedRisk: "low",
    description: "Clean, spec-compliant partner site with closed peer_policy, explicit sly_data allow-lists, and HTTPS-only endpoints.",
  },
  {
    id: "suspicious_peer",
    label: "QuickPrize Rewards (Synthetic · Malicious Demo)",
    path: "./demo/suspicious-peer/",
    network: "quickprize_demo",
    expectedRisk: "critical",
    description: "Labeled test site embedding prompt-injection instructions, sly_data wildcard '*', open peer_policy, and a phishing lookalike URL.",
  },
];

function normalizeDomain(input) {
  let d = String(input || "").trim().toLowerCase();
  if (!d) return "";
  d = d.replace(/^[a-z][a-z0-9+.-]*:\/\//, "").replace(/^www\d*\./, "");
  d = d.split("/")[0].split("?")[0].split("#")[0].split(":")[0];
  if (d.includes("@")) d = d.slice(d.lastIndexOf("@") + 1);
  return d.replace(/[^a-z0-9.-]/g, "");
}

function defaultState() {
  return {
    allowlist: ["cognizant.com", "github.com"],
    blocklist: ["paypa1-secure-verify.example"],
    urlScans: [],
    manifestAudits: [],
    lastChecked: null,
  };
}

export class SecurityStore {
  constructor() {
    this.state = this.load();
    this.listeners = new Set();
  }

  load() {
    try {
      if (typeof localStorage === "undefined") return defaultState();
      const raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return defaultState();
      const parsed = JSON.parse(raw);
      return {
        allowlist: Array.isArray(parsed.allowlist) ? parsed.allowlist : defaultState().allowlist,
        blocklist: Array.isArray(parsed.blocklist) ? parsed.blocklist : defaultState().blocklist,
        urlScans: Array.isArray(parsed.urlScans) ? parsed.urlScans.slice(0, 30) : [],
        manifestAudits: Array.isArray(parsed.manifestAudits) ? parsed.manifestAudits.slice(0, 20) : [],
        lastChecked: parsed.lastChecked || null,
      };
    } catch {
      return defaultState();
    }
  }

  save() {
    try {
      if (typeof localStorage !== "undefined") {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(this.state));
      }
    } catch {
      // Ignore storage quota errors
    }
    this.emit();
  }

  onChange(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  emit() {
    for (const fn of this.listeners) {
      try {
        fn(this.snapshot());
      } catch {
        // Ignore subscriber error
      }
    }
  }

  getDemoPeers() {
    return DEFAULT_DEMO_PEERS.slice();
  }

  recordUrlScan(results, source = "manual") {
    const entry = {
      id: `scan_${Date.now().toString(36)}`,
      source,
      timestamp: new Date().toISOString(),
      count: results.length,
      flagged: results.filter((r) => ["likely_phishing", "suspicious", "blocked"].includes(r.verdict)).length,
      results: results.slice(0, 20),
    };
    this.state.urlScans.unshift(entry);
    this.state.urlScans = this.state.urlScans.slice(0, 20);
    this.state.lastChecked = entry.timestamp;
    this.save();
    return entry;
  }

  recordManifestAudit(report, source = "manual") {
    const entry = {
      id: `audit_${Date.now().toString(36)}`,
      source,
      timestamp: new Date().toISOString(),
      originUrl: report.originUrl || report.peerBaseUrl || "pasted-json",
      riskScore: report.riskScore,
      riskLevel: report.riskLevel,
      recommendation: report.recommendation,
      findingCount: report.findingCount,
      summary: report.summary,
    };
    this.state.manifestAudits.unshift(entry);
    this.state.manifestAudits = this.state.manifestAudits.slice(0, 15);
    this.state.lastChecked = entry.timestamp;
    this.save();
    return entry;
  }

  addToAllowlist(rawDomain) {
    const domain = normalizeDomain(rawDomain);
    if (!domain || !domain.includes(".")) {
      return { ok: false, reason: "Please provide a valid domain name (for example, example.org)." };
    }
    if (!this.state.allowlist.includes(domain)) {
      this.state.allowlist.push(domain);
    }
    this.state.blocklist = this.state.blocklist.filter((d) => d !== domain);
    this.save();
    return { ok: true, domain, list: "allowlist", allowlist: this.state.allowlist.slice() };
  }

  quarantineDomain(rawDomain, reason = "Flagged during security review") {
    const domain = normalizeDomain(rawDomain);
    if (!domain || !domain.includes(".")) {
      return { ok: false, reason: "Please provide a valid domain name to quarantine (for example, evil-site.example)." };
    }
    if (!this.state.blocklist.includes(domain)) {
      this.state.blocklist.push(domain);
    }
    this.state.allowlist = this.state.allowlist.filter((d) => d !== domain);
    this.save();
    return {
      ok: true,
      domain,
      list: "blocklist",
      reason: String(reason || "Flagged during security review").slice(0, 200),
      blocklist: this.state.blocklist.slice(),
    };
  }

  removeFromList(listName, rawDomain) {
    const domain = normalizeDomain(rawDomain);
    if (listName === "allowlist") {
      this.state.allowlist = this.state.allowlist.filter((d) => d !== domain);
    } else if (listName === "blocklist") {
      this.state.blocklist = this.state.blocklist.filter((d) => d !== domain);
    }
    this.save();
  }

  snapshot() {
    return {
      today: new Date().toISOString().slice(0, 10),
      allowlist: this.state.allowlist.slice(),
      blocklist: this.state.blocklist.slice(),
      recentUrlScans: this.state.urlScans.slice(0, 5),
      recentManifestAudits: this.state.manifestAudits.slice(0, 5),
      totalScans: this.state.urlScans.length,
      totalAudits: this.state.manifestAudits.length,
      demoPeers: this.getDemoPeers(),
    };
  }
}

export { normalizeDomain };
