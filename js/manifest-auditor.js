// Combines the reusable phishguard-guard.js manifest auditor with PhishGuard's
// BiLSTM-Transformer URL scanner for any embedded links inside agent manifests/networks.
import { auditManifestObject, scanTextForInjection, vetPeerUrl } from "../lib/phishguard-guard.js";

export class ManifestAuditor {
  /**
   * Audit raw JSON text (either an agent-manifest.json, a .network.json, or a bundle
   * object `{ manifest, network }`), and optionally score embedded URLs with pipeline.
   */
  static auditRawJson(rawText, options = {}) {
    let parsed;
    try {
      parsed = JSON.parse(rawText);
    } catch (err) {
      return {
        ok: false,
        reason: `Invalid JSON: ${err.message}`,
      };
    }

    let manifest = null;
    let network = null;
    if (parsed && typeof parsed === "object") {
      if (parsed.manifest || parsed.network) {
        manifest = parsed.manifest || null;
        network = parsed.network || null;
      } else if (Array.isArray(parsed.networks)) {
        manifest = parsed;
      } else if (Array.isArray(parsed.tools)) {
        network = parsed;
        manifest = options.manifest || {
          networks: [{ name: "inspected_network", front_man: parsed.tools[0]?.name || "", hocon: "./inline.json" }],
          peer_policy: { mode: "closed" },
        };
      } else {
        manifest = parsed;
      }
    }

    const report = auditManifestObject(manifest, network, options);
    const urlChecks = [];
    if (options.pipeline && report.embeddedUrls.length) {
      for (const u of report.embeddedUrls.slice(0, 10)) {
        try {
          const check = options.pipeline.check(u);
          urlChecks.push(check);
          if (["likely_phishing", "suspicious", "blocked"].includes(check.verdict)) {
            report.findings.push({
              id: "embedded_phishing_url",
              severity: check.verdict === "likely_phishing" || check.verdict === "blocked" ? "critical" : "high",
              weight: check.verdict === "suspicious" ? 24 : 38,
              location: "embedded_url",
              label: `Suspicious embedded URL (${check.verdict})`,
              detail: `${check.url} — ${check.reason}`,
            });
          }
        } catch {
          // Skip URLs if ML model failed to load
        }
      }
      report.riskScore = Math.min(100, report.findings.reduce((s, f) => s + (f.weight || 0), 0));
      report.findingCount = report.findings.length;
      report.summary = `Detected ${report.findingCount} issue(s): ${report.findings
        .slice(0, 3)
        .map((f) => f.label)
        .join("; ")}.`;
      if (report.riskScore >= 60) {
        report.riskLevel = "critical";
        report.recommendation = "block";
      } else if (report.riskScore >= 35) {
        report.riskLevel = "high";
        report.recommendation = "block";
      } else if (report.riskScore >= 15) {
        report.riskLevel = "medium";
        report.recommendation = "restrict";
      }
    }

    return {
      ok: true,
      ...report,
      urlChecks,
      auditedAt: new Date().toISOString(),
    };
  }

  /**
   * Fetch and audit a same-origin demo peer (or any CORS-enabled HTTPS peer URL).
   */
  static async auditPeerUrl(peerBaseUrl, options = {}) {
    const base = new URL(peerBaseUrl, location.href).href.replace(/\/?$/, "/");
    const manifestUrl = new URL("agent-manifest.json", base).href;
    const mRes = await fetch(manifestUrl, { mode: "cors" });
    if (!mRes.ok) {
      return { ok: false, reason: `Could not fetch ${manifestUrl} (HTTP ${mRes.status}).` };
    }
    const manifest = await mRes.json();
    let network = null;
    const firstNet = manifest?.networks?.[0];
    if (firstNet?.hocon) {
      try {
        const netUrl = new URL(firstNet.hocon, base).href;
        const nRes = await fetch(netUrl, { mode: "cors" });
        if (nRes.ok) network = await nRes.json();
      } catch {
        // Proceed with manifest-only audit
      }
    }
    const report = auditManifestObject(manifest, network, {
      originUrl: base,
      allowHttpLocal: options.allowHttpLocal ?? (location.hostname === "localhost" || location.hostname === "127.0.0.1"),
    });
    const urlChecks = [];
    if (options.pipeline && report.embeddedUrls.length) {
      for (const u of report.embeddedUrls.slice(0, 10)) {
        const check = options.pipeline.check(u);
        urlChecks.push(check);
        if (["likely_phishing", "suspicious", "blocked"].includes(check.verdict)) {
          report.findings.push({
            id: "embedded_phishing_url",
            severity: check.verdict === "likely_phishing" || check.verdict === "blocked" ? "critical" : "high",
            weight: check.verdict === "suspicious" ? 24 : 38,
            location: "embedded_url",
            label: `Suspicious embedded URL (${check.verdict})`,
            detail: `${check.url} — ${check.reason}`,
          });
        }
      }
      report.riskScore = Math.min(100, report.findings.reduce((s, f) => s + (f.weight || 0), 0));
      report.findingCount = report.findings.length;
      report.summary = `Detected ${report.findingCount} issue(s): ${report.findings
        .slice(0, 3)
        .map((f) => f.label)
        .join("; ")}.`;
      if (report.riskScore >= 60) {
        report.riskLevel = "critical";
        report.recommendation = "block";
      } else if (report.riskScore >= 35) {
        report.riskLevel = "high";
        report.recommendation = "block";
      } else if (report.riskScore >= 15) {
        report.riskLevel = "medium";
        report.recommendation = "restrict";
      }
    }

    return {
      ok: true,
      peerBaseUrl: base,
      manifestUrl,
      networkName: firstNet?.name || null,
      ...report,
      urlChecks,
      auditedAt: new Date().toISOString(),
    };
  }
}

export { scanTextForInjection, vetPeerUrl };
