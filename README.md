# PhishGuard AgentWeb

**Browser-native phishing URL detector and Open Agentic Web manifest / prompt-injection trust auditor.**

**Live Demo:** https://abhijithvpillai2004.github.io/phishguard-agentweb/  
**Built for:** [Open Agentic Web Challenge](https://cognizant-agenticweb.devpost.com/) (MVP Profile 0.3) · **Author:** [Abhijith V Pillai](https://github.com/abhijithvpillai2004)  
**Architecture:** 100% static · Zero backend · Zero telemetry · MIT License

![PhishGuard AgentWeb Demo](./docs/demo.gif)

---

## Why PhishGuard AgentWeb?

In the Open Agentic Web, browser agents discover and call third-party sites dynamically through `agent-manifest.json` and `.network.json` files. That opens two new attack surfaces: phishing/spoofed links inside agent replies, and prompt-injection payloads hidden inside untrusted peer manifests.

PhishGuard AgentWeb screens **both** entirely inside the visitor's browser—before any cross-origin agent call is trusted or executed.

## Features

1. **In-Browser BiLSTM-Transformer Phishing URL Scanner *(No API Key Needed)***
   - Runs a hybrid 2-layer character BiLSTM + 2-block, 4-head word Transformer directly in JavaScript (`ml/weights.bin`, 5.2 MB Float32, lazy-loaded).
   - Handles full URLs (`http://`, `https://`, `www.`), defanged links (`hxxp://`, `[.]`, `(dot)`), and **bare domains** typed standalone or inside sentences (`google.com`, `g0ogle.com`, `sbi.co.in`) while ignoring emails and filenames (`notes.pdf`).
   - Detects `user@host` spoofing, punycode (`xn--`) homoglyphs, brand-lookalike edit distance, high-abuse TLDs, and deep subdomain nesting, with live SVG risk gauges and Transformer word-token ribbons.
   - Case-insensitive Watchlist overrides (`ALLOWED` / `BLOCKED`) and honest `UNVERIFIED` verdicts for unknown bare domains instead of guessing.

2. **Manifest & Prompt-Injection Auditor (`js/manifest-auditor.js`)**
   - Parses any `agent-manifest.json` / `.network.json` statically as inert JSON data—never executed.
   - Flags instruction overrides, API-key exfiltration phrasing, consent-bypass tricks, hidden zero-width Unicode, `sly_data` wildcards (`true` / `"*"`), open `peer_policy`, insecure HTTP endpoints, unresolved `${...}` substitutions, and embedded phishing URLs scored by the local ML model.
   - Includes two clearly labeled **same-origin synthetic demo peers** (`/demo/trusted-peer/` and `/demo/suspicious-peer/`), fetched only after an explicit user consent dialog.

3. **Drop-In Zero-Dependency Guard Library (`lib/phishguard-guard.js`)**
   - Reusable ES module any Open Agentic Web site can import to screen peer manifests before consenting to cross-origin calls:

   ```js
   import { auditManifestObject, vetPeerUrl } from "./lib/phishguard-guard.js";

   const report = auditManifestObject(peerManifest, peerNetwork, { originUrl });
   if (report.recommendation === "block") {
     throw new Error(`Blocked untrusted peer (${report.riskScore}/100): ${report.summary}`);
   }
   ```

4. **Multi-Agent Network & Grounded Actions (`phishguard_agentweb.network.json`)**
   - Two cooperating agents: `phishguard_concierge` (front agent) delegates watchlist & quarantine enforcement to `phishguard_analyst` (internal specialist).
   - Six grounded browser actions registered in `site-actions.js` (with compacted LLM tool payloads so free-tier BYOK keys stay under TPM rate limits):
     - Read: `get_security_state`, `scan_urls`, `audit_manifest`, `check_site_trust`
     - Write: `add_to_allowlist`
     - Irreversible: `quarantine_domain` *(always opens a confirmation dialog before executing)*
   - Supports **Direct BYOK** (Otari, OpenRouter, Google AI Studio / Gemini, Groq, OpenAI, Anthropic) directly browser → provider, with a synced **model dropdown + `↻ Load models` button** alongside free-text model entry.

5. **Visitor vs. Agent / Developer Mode & Interactive 3D Trust Stack**
   - Toggle between the end-user security console and the live Spec Inspector (`agent-manifest.json`, `phishguard_agentweb.network.json`, and copy-paste guard library snippet).
   - Pure CSS `preserve-3d` 4-plane Defense Topology stack (`js/visuals.js`) with scroll-linked spread, laser sweep feedback, and interactive layer focus.

## Security & Privacy Architecture

- **Zero backend server:** no prompts, URLs, manifests, or API keys ever touch a server we own.
- **Direct BYOK only:** verified via Stage 1 `P6 page.key`.
- **Static analysis only:** untrusted peer manifests are screened strictly as inert data.
- **Human-in-the-loop approvals:** peer inspection prompts for consent first, and `quarantine_domain` is marked `irreversible`.
- **Private-context isolation:** `sly_data` allow rules enumerate only `["last_domain"]` (never `true` or `"*"`).

## Project Structure

```text
phishguard-agentweb/
├── index.html                        # Console UI (Visitor + Agent/Dev modes)
├── styles.css                        # Swiss security instrument theme & 3D stack
├── agent-manifest.json               # Open Agentic Web MVP Profile 0.3 manifest
├── phishguard_agentweb.network.json  # 2-agent network (concierge + analyst)
├── links.json                        # Published links metadata
├── site-actions.js                   # 6 grounded browser actions (compacted LLM payloads)
├── site.js                           # Runtime mount, confirmation dialogs & model picker
├── lib/phishguard-guard.js           # Reusable zero-dependency guard library
├── js/                               # app.js, manifest-auditor.js, security-store.js, visuals.js
├── ml/                               # Pure-JS BiLSTM-Transformer + Float32 weights.bin (5.2 MB)
├── demo/                             # Labeled synthetic trusted & suspicious demo peers
├── runtime/                          # Vendored Open Agentic Web runtime (Apache 2.0, unmodified)
└── tests/                            # dev-server.mjs, guard.test.mjs, ml-esm.test.mjs + fixtures
```

## Run Locally & Verify

Requires Node.js 22+ (zero `npm install` needed):

```bash
# Run guard & full TensorFlow parity unit tests (11/11 tests)
node --test tests/guard.test.mjs tests/ml-esm.test.mjs

# Serve locally with CORS headers
node tests/dev-server.mjs 8080

# Official Stage 1 conformance check (from cognizant-ai-labs/agentic-web)
node conformance/check_site.mjs https://abhijithvpillai2004.github.io/phishguard-agentweb/ --scripted-only
```

## Hackathon Disclosure: Reused vs. Newly Built

- **Reused from prior project [`abhijithvpillai2004/phishguard`](https://github.com/abhijithvpillai2004/phishguard):**
  - Core v6 BiLSTM-Transformer weights (`ml/weights.bin`, `weights.json`, `vocab.json`, `config.json`), tokenizer logic (`ml/tokenize.js`), popular-domain list (`ml/popular.js`), core URL rule pipeline (`ml/pipeline.js`), and parity test fixtures (`tests/model_cases.json`, `tests/pipeline_cases.json`).
- **Vendored third-party runtime:**
  - Open Agentic Web reference runtime under `runtime/` and `chat-follow.js` from [`cognizant-ai-labs/agentic-web`](https://github.com/cognizant-ai-labs/agentic-web) (Apache License 2.0, unmodified).
- **Newly built for the Open Agentic Web Challenge:**
  - Browser ES-module ML loader (`ml/model.js`), signal explanations, and standalone/inline bare-domain URL extraction (`ml/pipeline.js`).
  - Open Agentic Web MVP Profile 0.3 `agent-manifest.json`, 2-agent `phishguard_agentweb.network.json`, `links.json`, compacted `site-actions.js`, `site.js` confirmation dialogs, synced model dropdown, and `↻ Load models` button.
  - Zero-dependency guard library (`lib/phishguard-guard.js`), manifest auditor (`js/manifest-auditor.js`), browser-local security store (`js/security-store.js`), and two synthetic demo peers (`demo/`).
  - Swiss Security Instrument UI, interactive 3D Trust Stack, SVG risk gauges, and token ribbons (`index.html`, `styles.css`, `favicon.svg`, `js/visuals.js`).
  - Local CORS dev server and test suite (`tests/dev-server.mjs`, `tests/guard.test.mjs`, `tests/ml-esm.test.mjs`), plus CORS configs (`_headers`, `vercel.json`).

## License

MIT — see [LICENSE](./LICENSE). Vendored `runtime/` remains Apache License 2.0 (`runtime/LICENSE.txt`).
