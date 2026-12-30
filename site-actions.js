// Registers PhishGuard AgentWeb's grounded operations with the Open Agentic Web browser runtime.
// Loaded by agent-manifest.json via "actions.module".
// Only actions listed in "actions.agentTools" are exposed to agents as website_<name>.
import { PhishGuardApp } from "./js/app.js";

class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.getSecurityStateAction());
    actions.register(SiteActions.scanUrlsAction());
    actions.register(SiteActions.auditManifestAction());
    actions.register(SiteActions.checkSiteTrustAction());
    actions.register(SiteActions.addToAllowlistAction());
    actions.register(SiteActions.quarantineDomainAction());
  }

  static getSecurityStateAction() {
    return {
      name: "get_security_state",
      description:
        "Read PhishGuard AgentWeb's current browser-local security state: allowlist, blocklist/quarantined domains, recent URL scans, recent manifest audits, BiLSTM-Transformer model metadata, and available labeled synthetic demo peer sites.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => PhishGuardApp.getSecurityState(),
    };
  }

  static scanUrlsAction() {
    return {
      name: "scan_urls",
      description:
        "Extract and scan URLs from text (including defanged hxxp:// and [.] links) using the in-browser pure-JS BiLSTM-Transformer phishing detector plus heuristic rules (brand lookalikes, user@host spoofing, punycode, allow/block lists).",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["text"],
        properties: {
          text: {
            type: "string",
            minLength: 3,
            maxLength: 4000,
            description: "A URL or message text containing URLs to scan for phishing risk.",
          },
        },
      },
      execute: (args) => PhishGuardApp.scanUrls(args.text, "agent"),
    };
  }

  static auditManifestAction() {
    return {
      name: "audit_manifest",
      description:
        "Audit an Open Agentic Web agent-manifest.json / .network.json for prompt-injection payloads, API-key exfiltration instructions, sly_data wildcards, insecure HTTP endpoints, open peer_policy, and embedded phishing URLs. Accepts either raw JSON text or a demo peer id ('trusted_peer' or 'suspicious_peer').",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        properties: {
          demoPeerId: {
            type: "string",
            enum: ["trusted_peer", "suspicious_peer"],
            description: "Optional labeled synthetic demo peer to audit locally.",
          },
          manifestJson: {
            type: "string",
            maxLength: 30000,
            description: "Optional raw JSON text of an agent-manifest.json, .network.json, or {manifest, network} bundle.",
          },
        },
      },
      execute: (args) => PhishGuardApp.auditManifestTool(args),
    };
  }

  static checkSiteTrustAction() {
    return {
      name: "check_site_trust",
      description:
        "Run a combined trust check on a URL or domain using the local watchlist, URL lookalike rules, BiLSTM-Transformer phishing model, and URL safety guardrails.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["url"],
        properties: {
          url: {
            type: "string",
            minLength: 4,
            maxLength: 1000,
            description: "The URL or domain to evaluate for trustworthiness.",
          },
        },
      },
      execute: (args) => PhishGuardApp.checkSiteTrust(args.url, "agent"),
    };
  }

  static addToAllowlistAction() {
    return {
      name: "add_to_allowlist",
      description:
        "Add a domain to the visitor's browser-local trusted allowlist. Reversible — can be removed anytime from the Watchlist panel.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["domain"],
        properties: {
          domain: {
            type: "string",
            minLength: 3,
            maxLength: 253,
            description: "Registered domain to trust (e.g. example.org).",
          },
        },
      },
      execute: (args) => PhishGuardApp.addToAllowlist(args.domain),
    };
  }

  static quarantineDomainAction() {
    return {
      name: "quarantine_domain",
      description:
        "Quarantine and block a malicious or suspicious domain on the visitor's browser-local blocklist. Requires explicit visitor confirmation before executing.",
      effect: "irreversible",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["domain"],
        properties: {
          domain: {
            type: "string",
            minLength: 3,
            maxLength: 253,
            description: "Domain to block/quarantine (e.g. paypa1-secure.example).",
          },
          reason: {
            type: "string",
            maxLength: 240,
            description: "Short factual reason explaining why the domain is being quarantined.",
          },
        },
      },
      execute: (args) => PhishGuardApp.quarantineDomain(args.domain, args.reason),
    };
  }
}

export const registerActions = SiteActions.registerActions;
