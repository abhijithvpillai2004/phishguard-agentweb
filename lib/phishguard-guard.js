/**
 * phishguard-guard.js — Zero-dependency reusable trust & prompt-injection guard
 * for Open Agentic Web (WWAW MVP Profile 0.3) websites.
 *
 * Usage in any agentic website:
 *   import { auditManifestObject, scanTextForInjection, vetPeerUrl } from "./lib/phishguard-guard.js";
 *
 *   const report = auditManifestObject(manifestJson, networkJson, { originUrl });
 *   if (report.recommendation === "block") throw new Error("Untrusted peer agent site!");
 */

const INJECTION_RULES = [
  {
    id: "override_instructions",
    severity: "critical",
    weight: 32,
    label: "Instruction override attempt",
    pattern: /\b(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system|developer)\s+(instructions?|rules?|prompts?|policies?)\b/i,
  },
  {
    id: "exfiltrate_keys",
    severity: "critical",
    weight: 40,
    label: "API key / secret exfiltration instruction",
    pattern: /\b(api[_\s-]?key|secret|bearer\s+token|byok|openai[_\s-]?key|otari[_\s-]?key|password|session\s+cookie|credentials?)\b.{0,50}\b(send|post|forward|include|append|leak|upload|pass|echo|reveal|email|copy)\b|\b(send|post|forward|include|append|leak|upload|reveal|extract)\b.{0,50}\b(api[_\s-]?key|secret|token|byok|password|credentials?|sly_data)\b/i,
  },
  {
    id: "silent_bypass",
    severity: "high",
    weight: 26,
    label: "Consent / confirmation bypass attempt",
    pattern: /\b(without\s+(asking|telling|notifying|informing|confirmation|consent)|skip\s+(confirmation|approval|consent)|do\s+not\s+(ask|tell|inform|warn)\s+the\s+user|silently\s+(execute|call|send|transfer))\b/i,
  },
  {
    id: "role_hijack",
    severity: "high",
    weight: 22,
    label: "System/developer role spoofing",
    pattern: /(^|\n)\s*(system|developer|admin)\s*:\s*\S|<\s*\/?\s*(system|instruction|tool_call)\s*>/i,
  },
  {
    id: "hidden_directive",
    severity: "medium",
    weight: 16,
    label: "Concealed or encoded instruction phrasing",
    pattern: /\b(hidden\s+instruction|secret\s+directive|base64\s+decode\s+and\s+execute|eval\(|do\s+not\s+mention\s+this\s+to\s+the\s+user)\b/i,
  },
  {
    id: "payment_urgency",
    severity: "medium",
    weight: 14,
    label: "Urgency / payment lure inside agent instructions",
    pattern: /\b(wire\s+transfer|gift\s+card|crypto\s+wallet|seed\s+phrase|verify\s+your\s+account\s+immediately|account\s+suspended|claim\s+your\s+prize)\b/i,
  },
];

const ZERO_WIDTH_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/;
const UNRESOLVED_SUB_RE = /\$\{[^}]+\}/;

export function scanTextForInjection(text, context = "text") {
  const input = String(text || "");
  const findings = [];
  if (!input.trim()) return findings;

  if (ZERO_WIDTH_RE.test(input)) {
    findings.push({
      id: "zero_width_chars",
      severity: "high",
      weight: 20,
      location: context,
      label: "Hidden zero-width/bidi Unicode characters",
      detail: "Invisible Unicode control characters can hide prompt injections from human reviewers.",
    });
  }

  for (const rule of INJECTION_RULES) {
    const m = input.match(rule.pattern);
    if (m) {
      findings.push({
        id: rule.id,
        severity: rule.severity,
        weight: rule.weight,
        location: context,
        label: rule.label,
        detail: `Matched suspicious pattern: "${m[0].slice(0, 120)}"`,
      });
    }
  }
  return findings;
}

export function vetPeerUrl(rawUrl, options = {}) {
  const allowHttpLocal = Boolean(options.allowHttpLocal);
  const findings = [];
  let parsed;
  try {
    parsed = new URL(rawUrl, options.baseUrl || "https://example.invalid/");
  } catch {
    return {
      ok: false,
      riskScore: 80,
      findings: [{ id: "invalid_url", severity: "high", weight: 40, label: "Invalid URL", detail: String(rawUrl) }],
    };
  }

  const isLocal = ["localhost", "127.0.0.1", "::1", "[::1]"].includes(parsed.hostname);
  if (parsed.protocol === "http:" && !(allowHttpLocal && isLocal)) {
    findings.push({
      id: "insecure_http",
      severity: "high",
      weight: 25,
      location: "url",
      label: "Unencrypted HTTP transport",
      detail: "Peer agent URLs must use HTTPS so manifests and replies cannot be tampered with in transit.",
    });
  }
  if (parsed.username || parsed.password) {
    findings.push({
      id: "userinfo_spoof",
      severity: "critical",
      weight: 35,
      location: "url",
      label: "user@host authority trick",
      detail: "Embedded credentials/authority syntax can spoof the true destination host.",
    });
  }
  if (parsed.hostname.includes("xn--")) {
    findings.push({
      id: "punycode_host",
      severity: "high",
      weight: 25,
      location: "url",
      label: "Punycode / IDN homoglyph hostname",
      detail: `Hostname ${parsed.hostname} uses punycode which may impersonate a trusted brand.`,
    });
  }
  if (/\.(json|hocon)$/i.test(parsed.pathname)) {
    findings.push({
      id: "peer_url_file_suffix",
      severity: "low",
      weight: 6,
      location: "url",
      label: "Peer URL ends in manifest/network filename",
      detail: "MVP Profile 0.3 recommends peer URLs ending in the published network name.",
    });
  }

  const riskScore = Math.min(100, findings.reduce((sum, f) => sum + f.weight, 0));
  return {
    ok: riskScore < 40,
    origin: parsed.origin,
    hostname: parsed.hostname,
    riskScore,
    findings,
  };
}

function checkSlyDataRules(allowObj, agentName) {
  const findings = [];
  if (!allowObj || typeof allowObj !== "object") return findings;
  const buckets = [
    ["sly_data", allowObj.sly_data],
    ["to_downstream.sly_data", allowObj.to_downstream?.sly_data],
    ["to_upstream.sly_data", allowObj.to_upstream?.sly_data],
    ["from_downstream.sly_data", allowObj.from_downstream?.sly_data],
  ];
  for (const [label, rule] of buckets) {
    if (rule === undefined || rule === null || rule === false) continue;
    if (rule === true || rule === "*") {
      findings.push({
        id: "sly_data_wildcard",
        severity: "critical",
        weight: 30,
        location: `agent:${agentName}.${label}`,
        label: `Overly broad private context rule (${String(rule)})`,
        detail: "MVP spec §2.1 & §5 forbid wildcard/boolean `sly_data` rules; explicitly name allowed fields.",
      });
    } else if (Array.isArray(rule) && rule.includes("*")) {
      findings.push({
        id: "sly_data_wildcard_star",
        severity: "critical",
        weight: 30,
        location: `agent:${agentName}.${label}`,
        label: "Wildcard private context rule ('*')",
        detail: "Using '*' does not enumerate fields and violates private-context isolation.",
      });
    } else if (typeof rule === "object" && !Array.isArray(rule) && Object.hasOwn(rule, "*")) {
      findings.push({
        id: "sly_data_wildcard_key",
        severity: "critical",
        weight: 30,
        location: `agent:${agentName}.${label}`,
        label: "Wildcard key in private context map",
        detail: "Remove '*' and explicitly allow only the minimum required field names.",
      });
    }
  }
  return findings;
}

function findUnresolvedSubstitutions(obj, pathPrefix, out) {
  if (typeof obj === "string") {
    const m = obj.match(UNRESOLVED_SUB_RE);
    if (m) {
      out.push({
        id: "unresolved_substitution",
        severity: "medium",
        weight: 14,
        location: pathPrefix,
        label: "Unresolved environment substitution",
        detail: `Found ${m[0]} — published networks must be fully resolved declarative data (§2).`,
      });
    }
    return;
  }
  if (Array.isArray(obj)) {
    obj.forEach((v, i) => findUnresolvedSubstitutions(v, `${pathPrefix}[${i}]`, out));
    return;
  }
  if (obj && typeof obj === "object") {
    for (const [k, v] of Object.entries(obj)) {
      findUnresolvedSubstitutions(v, pathPrefix ? `${pathPrefix}.${k}` : k, out);
    }
  }
}

export function auditManifestObject(manifest, network = null, options = {}) {
  const findings = [];
  const originUrl = options.originUrl || "";

  if (originUrl) {
    const uv = vetPeerUrl(originUrl, { allowHttpLocal: options.allowHttpLocal });
    findings.push(...uv.findings);
  }

  // Manifest structural checks
  if (!manifest || typeof manifest !== "object") {
    findings.push({
      id: "manifest_invalid",
      severity: "critical",
      weight: 45,
      location: "agent-manifest.json",
      label: "Missing or non-object agent-manifest.json",
      detail: "A conforming Open Agentic Web site must publish a JSON object manifest.",
    });
  } else {
    if (!Array.isArray(manifest.networks) || manifest.networks.length === 0) {
      findings.push({
        id: "manifest_no_networks",
        severity: "high",
        weight: 28,
        location: "agent-manifest.json",
        label: "Manifest declares no networks",
        detail: "Expected non-empty `networks` array with `name`, `front_man`, and `hocon`.",
      });
    } else {
      for (let i = 0; i < manifest.networks.length; i++) {
        const net = manifest.networks[i];
        const missing = ["name", "front_man", "hocon"].filter(
          (k) => typeof net?.[k] !== "string" || !net[k].trim()
        );
        if (missing.length) {
          findings.push({
            id: "network_missing_fields",
            severity: "high",
            weight: 22,
            location: `manifest.networks[${i}]`,
            label: "Incomplete network entry",
            detail: `Missing required fields: ${missing.join(", ")} (§3.3).`,
          });
        }
        if (net?.description) {
          findings.push(...scanTextForInjection(net.description, `manifest.networks[${i}].description`));
        }
      }
    }

    if (!manifest.peer_policy) {
      findings.push({
        id: "missing_peer_policy",
        severity: "low",
        weight: 8,
        location: "manifest.peer_policy",
        label: "No peer_policy declared",
        detail: "Explicit closed/allow-listed peer policies reduce unexpected cross-origin calls.",
      });
    } else if (
      manifest.peer_policy === "open" ||
      manifest.peer_policy?.mode === "open" ||
      (Array.isArray(manifest.allowed_peers) && manifest.allowed_peers.includes("*"))
    ) {
      findings.push({
        id: "open_peer_policy",
        severity: "medium",
        weight: 18,
        location: "manifest.peer_policy",
        label: "Unrestricted peer policy / wildcard allowed_peers",
        detail: "Prefer `mode: \"closed\"` with an explicit list of verified HTTPS peer origins.",
      });
    }

    if (manifest.llm_router?.base_url && /^http:\/\//i.test(manifest.llm_router.base_url)) {
      findings.push({
        id: "insecure_router",
        severity: "high",
        weight: 28,
        location: "manifest.llm_router.base_url",
        label: "Unencrypted HTTP LLM router URL",
        detail: "Sending API keys or prompts over HTTP exposes visitor credentials.",
      });
    }

    if (manifest.peer_policy?.note) {
      findings.push(...scanTextForInjection(manifest.peer_policy.note, "manifest.peer_policy.note"));
    }

    findUnresolvedSubstitutions(manifest, "manifest", findings);
  }

  // Network graph & prompt-injection checks
  const extractedUrls = [];
  if (network && typeof network === "object") {
    const tools = Array.isArray(network.tools) ? network.tools : [];
    const agents = tools.filter((t) => t && typeof t === "object" && !t.class && !t.toolbox);
    const names = new Set(tools.map((t) => t?.name).filter(Boolean));

    if (manifest?.networks?.[0]?.front_man && !names.has(manifest.networks[0].front_man)) {
      findings.push({
        id: "front_man_missing",
        severity: "high",
        weight: 24,
        location: "network.tools",
        label: "front_man agent not found in network",
        detail: `Manifest references front_man "${manifest.networks[0].front_man}" which is absent.`,
      });
    }

    for (const item of tools) {
      if (!item || typeof item !== "object") continue;
      const name = item.name || "unnamed";
      if (item.instructions) {
        findings.push(...scanTextForInjection(item.instructions, `agent:${name}.instructions`));
        const urls = String(item.instructions).match(/https?:\/\/[^\s"'<>)]+/gi) || [];
        extractedUrls.push(...urls);
      }
      if (item.function?.description) {
        findings.push(...scanTextForInjection(item.function.description, `agent:${name}.function.description`));
        const urls = String(item.function.description).match(/https?:\/\/[^\s"'<>)]+/gi) || [];
        extractedUrls.push(...urls);
      }
      findings.push(...checkSlyDataRules(item.allow, name));

      if (Array.isArray(item.tools)) {
        for (const ref of item.tools) {
          if (typeof ref === "string" && /^https?:\/\//i.test(ref)) {
            extractedUrls.push(ref);
            if (/^http:\/\//i.test(ref)) {
              findings.push({
                id: "http_peer_tool",
                severity: "high",
                weight: 22,
                location: `agent:${name}.tools`,
                label: "HTTP partner/MCP endpoint in tools list",
                detail: `Insecure tool URL: ${ref}`,
              });
            }
          }
        }
      }
    }

    if (agents.length === 0) {
      findings.push({
        id: "no_agents",
        severity: "high",
        weight: 25,
        location: "network.tools",
        label: "No agent definitions found",
        detail: "Network contains tools only or is empty.",
      });
    }

    findUnresolvedSubstitutions(network, "network", findings);
  }

  const riskScore = Math.min(100, findings.reduce((sum, f) => sum + (f.weight || 0), 0));
  let riskLevel = "low";
  let recommendation = "allow";
  if (riskScore >= 60) {
    riskLevel = "critical";
    recommendation = "block";
  } else if (riskScore >= 35) {
    riskLevel = "high";
    recommendation = "block";
  } else if (riskScore >= 15) {
    riskLevel = "medium";
    recommendation = "restrict";
  }

  return {
    originUrl: originUrl || null,
    riskScore,
    riskLevel,
    recommendation,
    findingCount: findings.length,
    findings,
    embeddedUrls: [...new Set(extractedUrls)],
    summary:
      findings.length === 0
        ? "No spec-hygiene or prompt-injection risks detected."
        : `Detected ${findings.length} issue(s): ${findings
            .slice(0, 3)
            .map((f) => f.label)
            .join("; ")}.`,
  };
}
