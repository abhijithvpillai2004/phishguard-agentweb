# PhishGuard AgentWeb

**Browser-native phishing URL detector & Open Agentic Web manifest / prompt-injection trust auditor.**
Built for the **Open Agentic Web Challenge** (MVP Profile 0.3) — 100% static, zero backend, zero telemetry, visitor API keys stay strictly browser → provider.

## What It Does

1. **In-Browser BiLSTM-Transformer Phishing URL Scanner (No API key required)**
   - Runs a real hybrid 2-layer character BiLSTM + 2-block, 4-head word Transformer directly in JavaScript (`ml/weights.bin`, ~5.2 MB Float32, lazy-loaded).
   - Extracts & refangs obfuscated links (`hxxp://`, `[.]`, `(dot)`), catches `user@host` spoofing, punycode (`xn--`) homoglyphs, brand-lookalike edit distance, and explains risk signals.
2. **Agent Manifest & Prompt-Injection Auditor (`js/manifest-auditor.js`)**
   - Audits any `agent-manifest.json` / `.network.json` statically as untrusted data for instruction overrides, API-key exfiltration phrasing, consent-bypass tricks, hidden zero-width Unicode, `sly_data` wildcards (`true` / `"*"`), open `peer_policy`, insecure HTTP routers/peers, unresolved `${...}` substitutions, and embedded phishing URLs scored by the ML model.
   - Ships two clearly labeled **same-origin synthetic demo peers** (`/demo/trusted-peer/` and `/demo/suspicious-peer/`) audited only after an explicit user consent dialog.
3. **Reusable Zero-Dependency Guard Library (`lib/phishguard-guard.js`)**
   - Drop-in ES module any Open Agentic Web developer can import before consenting to cross-origin agent calls:
     ```js
     import { auditManifestObject, vetPeerUrl } from "./lib/phishguard-guard.js";

     const report = auditManifestObject(peerManifest, peerNetwork, { originUrl });
     if (report.recommendation === "block") {
       throw new Error(`Blocked untrusted peer (${report.riskScore}/100): ${report.summary}`);
     }
     ```
4. **Multi-Agent Network & Grounded Actions (`phishguard_agentweb.network.json`)**
   - `phishguard_concierge` (front agent) delegates watchlist & quarantine enforcement to `phishguard_analyst` (internal specialist agent).
   - Exposes 6 grounded browser actions via `site-actions.js`: `get_security_state`, `scan_urls`, `audit_manifest`, `check_site_trust`, `add_to_allowlist` (`write`), and `quarantine_domain` (`irreversible` — always opens a custom confirmation dialog before executing).
   - Supports **BYOK** (Otari, OpenAI, OpenRouter, Gemini, Anthropic, Groq, Hugging Face) directly from the browser using the Apache 2.0 reference runtime under `runtime/`.
5. **Visitor vs. Agent / Developer Mode Switch**
   - Toggle between the end-user threat scanner and the live spec inspector (shows `agent-manifest.json`, `.network.json`, and copy-paste guard library snippet).

## Hackathon Disclosure: Reused vs. Newly Built

- **Reused from prior project [`abhijithvpillai2004/phishguard`](https://github.com/abhijithvpillai2004/phishguard):**
  - Core v6 BiLSTM-Transformer trained weights (`weights.bin` exported from `src/ml/weights_data.js`, `weights.json`, `vocab.json`, `config.json`), tokenizer logic (`ml/tokenize.js`), popular-domain list (`ml/popular.js`), and core URL rule pipeline (`ml/pipeline.js`).
  - Parity test fixtures (`tests/model_cases.json`, `tests/pipeline_cases.json`).
- **Vendored third-party runtime:**
  - Open Agentic Web browser runtime under `runtime/` and `chat-follow.js` from [`cognizant-ai-labs/agentic-web`](https://github.com/cognizant-ai-labs/agentic-web) (Apache License 2.0).
- **Newly built for the Open Agentic Web Challenge:**
  - Browser ES-module ML port with raw binary Float32 lazy-loading (`ml/model.js`, `ml/pipeline.js` signal explainer).
  - Open Agentic Web MVP Profile 0.3 `agent-manifest.json`, 2-agent `phishguard_agentweb.network.json`, `site-actions.js`, `site.js` confirmation dialogs, and `links.json`.
  - Reusable zero-dependency `lib/phishguard-guard.js` trust & prompt-injection guard library.
  - `js/manifest-auditor.js`, `js/security-store.js`, `js/app.js`, SOC dashboard UI (`index.html`, `styles.css`, `favicon.svg`), and two labeled synthetic demo peers (`demo/trusted-peer/`, `demo/suspicious-peer/`).
  - Guard test suite (`tests/guard.test.mjs`), ESM parity runner (`tests/ml-esm.test.mjs`), and CORS configs (`_headers`, `vercel.json`).

## Run Locally & Verify

Requires Node.js 22+ (zero npm installs required):

```bash
# Run unit & ML parity tests
node --test tests/guard.test.mjs
node --test tests/ml-esm.test.mjs

# Serve statically (Python or any static server)
python -m http.server 8080

# Run the official Stage 1 conformance check against your live URL
node conformance/check_site.mjs https://your-site.example/
```

## Security & Privacy Architecture

- **No backend server.** Zero prompts, URLs, manifests, or API keys are transmitted to any server we control.
- **Direct BYOK only.** Visitor API keys entered in the runtime settings go strictly from the browser directly to the chosen LLM provider/router.
- **Static analysis only.** Untrusted peer manifests and agent instructions are parsed strictly as inert JSON/strings and never executed.
- **Explicit human approval.** Cross-peer inspection prompts for consent first, and `quarantine_domain` is marked `irreversible` so the runtime always opens a confirmation dialog.
- **Explicit private-context isolation.** `sly_data` allow rules enumerate only `["last_domain"]` (never `true` or `"*"`).

## License

MIT — see [LICENSE](./LICENSE). Vendored `runtime/` remains Apache License 2.0 (`runtime/LICENSE.txt`).
