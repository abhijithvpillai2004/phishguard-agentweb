// Mounts the Open Agentic Web browser runtime inside #agent-app.
// Uses the official Apache 2.0 reference runtime (cognizant-ai-labs/agentic-web).
import { ChatFollow } from "./chat-follow.js";

export class AssistantMount {
  static GREETING =
    "I'm PhishGuard AgentWeb's browser-native security concierge. Ask me to scan suspicious or defanged URLs with the local BiLSTM-Transformer model, audit agent manifests for prompt injection & sly_data leaks, inspect our synthetic demo peers, or manage your local watchlist.";

  static DIALOGS = {
    quarantine_domain: {
      title: "Quarantine this domain?",
      sentence:
        "This will add the domain below to your browser-local blocklist so PhishGuard flags it immediately on future checks.",
      confirm: "Quarantine domain",
      decline: "Keep unchecked",
    },
  };

  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      AssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = AssistantMount.review;
      AssistantMount.defaultConsent = booted.engine.onConsent;
      booted.engine.onConsent = AssistantMount.consent;
      ChatFollow.start(document.querySelector("#agent-app"));
      const needsKey = AssistantMount.needsKey(booted.engine);
      if (status) {
        status.textContent = needsKey
          ? "Ready for BYOK AI chat — add any OpenAI-compatible key (Otari / OpenAI / OpenRouter) below, or use the local ML scanner above with zero key."
          : "Assistant connected with local PhishGuard security tools.";
      }
      if (!needsKey) AssistantMount.greet();
      return booted.engine;
    } catch (error) {
      if (status) {
        status.textContent =
          "AI chat runtime could not load. The local BiLSTM-Transformer URL Scanner and Manifest Auditor above still work 100% offline.";
      }
      console.error("Assistant startup failed", error);
      return null;
    }
  }

  static needsKey(engine) {
    return (
      !engine.mockLLM &&
      !engine.publisherFundedLLM &&
      (!engine.byokKey || engine.byokKey === "demo")
    );
  }

  static greet() {
    const first = document.querySelector("#ns-msgs .ns-msg.bot");
    if (first) first.textContent = AssistantMount.GREETING;
  }

  static async review(items) {
    const pageOrigin = new URL(document.URL).origin;
    const own = items.length === 1 && items[0].origin === pageOrigin;
    if (own && Object.hasOwn(AssistantMount.DIALOGS, items[0].action)) {
      const item = items[0];
      const meta = AssistantMount.DIALOGS[item.action];
      const args = item.arguments || {};
      const details = {
        Domain: args.domain || "(missing)",
        Reason: args.reason || "Flagged during security review",
        Destination: pageOrigin,
        Scope: "Browser-local blocklist (zero external calls)",
      };
      const exact = `${item.action} on ${item.origin} (${item.effect})\n${JSON.stringify(args, null, 2)}`;
      const confirmed = await new Promise((resolve) =>
        AssistantMount.openDialog({ ...meta, details, exact }, resolve)
      );
      AssistantMount.keepFocusInChat();
      return confirmed;
    }
    const confirmed = await AssistantMount.defaultReview(items);
    AssistantMount.keepFocusInChat();
    return confirmed;
  }

  static async consent(info) {
    const decision = await AssistantMount.defaultConsent(info);
    AssistantMount.keepFocusInChat();
    return decision;
  }

  static openDialog(content, resolve) {
    const dialog = document.createElement("dialog");
    dialog.className = "pg-dialog assistant-review";
    dialog.setAttribute("aria-labelledby", "assistant-review-title");
    const heading = document.createElement("h3");
    heading.id = "assistant-review-title";
    heading.textContent = content.title;
    heading.tabIndex = -1;
    const sentence = document.createElement("p");
    sentence.textContent = content.sentence;
    const list = document.createElement("dl");
    for (const [label, value] of Object.entries(content.details)) {
      const dt = document.createElement("dt");
      dt.textContent = label;
      const dd = document.createElement("dd");
      dd.textContent = String(value);
      list.append(dt, dd);
    }
    const exact = document.createElement("details");
    const sum = document.createElement("summary");
    sum.textContent = "Technical details";
    const pre = document.createElement("pre");
    pre.textContent = content.exact;
    exact.append(sum, pre);

    const actions = document.createElement("div");
    actions.className = "dialog-actions";
    const confirmBtn = document.createElement("button");
    confirmBtn.type = "button";
    confirmBtn.className = "btn btn-danger";
    confirmBtn.textContent = content.confirm;
    confirmBtn.addEventListener("click", () => dialog.close("confirm"));
    const declineBtn = document.createElement("button");
    declineBtn.type = "button";
    declineBtn.className = "btn btn-ghost";
    declineBtn.textContent = content.decline;
    declineBtn.addEventListener("click", () => dialog.close("decline"));
    actions.append(confirmBtn, declineBtn);

    dialog.addEventListener("close", () => {
      dialog.remove();
      resolve(dialog.returnValue === "confirm");
    });
    dialog.append(heading, sentence, list, exact, actions);
    document.body.append(dialog);
    dialog.showModal();
    heading.focus();
  }

  static keepFocusInChat() {
    if (document.activeElement === document.body || document.activeElement === null) {
      document.querySelector("#ns-input")?.focus();
    }
  }
}

if (typeof window !== "undefined") {
  await AssistantMount.start();
}
