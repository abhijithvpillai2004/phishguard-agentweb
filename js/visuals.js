// Subtle, GPU-composited 3D perspective & scroll-reveal enhancements for PhishGuard AgentWeb.
// Zero external dependencies, fully offline-safe, honors prefers-reduced-motion.

const REDUCED_MOTION = () =>
  typeof window !== "undefined" &&
  window.matchMedia &&
  window.matchMedia("(prefers-reduced-motion: reduce)").matches;

export class Visuals {
  static init() {
    if (typeof document === "undefined") return;
    Visuals.initPrismTilt();
    Visuals.initScrollReveals();
    Visuals.initLayerChips();
    Visuals.initNavHighlight();
  }

  // Mouse-reactive 3D tilt on the Hero Trust Stack (desktop fine pointers only).
  static initPrismTilt() {
    const stage = document.querySelector(".prism-stage");
    const stack = document.querySelector(".prism-stack");
    if (!stage || !stack || REDUCED_MOTION()) return;

    const canHover = window.matchMedia("(hover: hover) and (pointer: fine)").matches;
    if (!canHover) return;

    let rafId = null;
    let targetRx = 14;
    let targetRy = -22;
    let curRx = targetRx;
    let curRy = targetRy;

    const step = () => {
      curRx += (targetRx - curRx) * 0.1;
      curRy += (targetRy - curRy) * 0.1;
      stack.style.setProperty("--rx", `${curRx.toFixed(2)}deg`);
      stack.style.setProperty("--ry", `${curRy.toFixed(2)}deg`);
      if (Math.abs(targetRx - curRx) > 0.05 || Math.abs(targetRy - curRy) > 0.05) {
        rafId = requestAnimationFrame(step);
      } else {
        rafId = null;
      }
    };

    stage.addEventListener("pointermove", (e) => {
      const rect = stage.getBoundingClientRect();
      const nx = (e.clientX - rect.left) / rect.width - 0.5;
      const ny = (e.clientY - rect.top) / rect.height - 0.5;
      targetRy = -22 + nx * 24;
      targetRx = 14 - ny * 18;
      stack.classList.add("is-interacting");
      if (!rafId) rafId = requestAnimationFrame(step);
    });

    stage.addEventListener("pointerleave", () => {
      targetRx = 14;
      targetRy = -22;
      stack.classList.remove("is-interacting");
      if (!rafId) rafId = requestAnimationFrame(step);
    });
  }

  // Highlight a specific layer inside the 3D Trust Stack when clicking its legend pill.
  static initLayerChips() {
    const buttons = document.querySelectorAll("[data-prism-focus]");
    const stack = document.querySelector(".prism-stack");
    const caption = document.querySelector("#prism-caption");
    if (!buttons.length || !stack) return;

    const notes = {
      all: "Four client-side defense planes execute inside your browser before any cross-origin agent call.",
      url: "Layer 01 · Pure-JS tokenizer & BiLSTM-Transformer scores raw and defanged URLs locally (5.2 MB weights.bin).",
      manifest: "Layer 02 · Static parser catches prompt-injection phrasing, key exfiltration, sly_data wildcards, and HTTP leaks.",
      policy: "Layer 03 · Local allowlist/blocklist + explicit consent modal gates every peer inspection and quarantine write.",
      byok: "Layer 04 · Direct browser-to-provider BYOK routing ensures visitor API keys never touch any intermediary server.",
    };

    buttons.forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.dataset.prismFocus || "all";
        buttons.forEach((b) => {
          const active = b === btn;
          b.classList.toggle("active", active);
          b.setAttribute("aria-pressed", String(active));
        });
        stack.dataset.focus = key;
        if (caption && notes[key]) caption.textContent = notes[key];
      });
    });
  }

  // Progressive section reveal via IntersectionObserver (content stays visible without JS / reduced motion).
  static initScrollReveals() {
    const targets = document.querySelectorAll("[data-reveal]");
    if (!targets.length) return;
    if (REDUCED_MOTION() || !("IntersectionObserver" in window)) {
      targets.forEach((el) => el.classList.add("is-visible"));
      return;
    }

    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            observer.unobserve(entry.target);
          }
        }
      },
      { threshold: 0.08, rootMargin: "0px 0px -30px 0px" }
    );

    targets.forEach((el) => {
      const rect = el.getBoundingClientRect();
      if (rect.top < window.innerHeight * 0.92) {
        el.classList.add("is-visible");
      } else {
        observer.observe(el);
      }
    });
  }

  // Subtle active-link highlight in the sticky header while scrolling.
  static initNavHighlight() {
    const links = Array.from(document.querySelectorAll('.topbar nav a[href^="#"]'));
    if (!links.length || !("IntersectionObserver" in window)) return;
    const map = new Map();
    links.forEach((a) => {
      const target = document.querySelector(a.getAttribute("href"));
      if (target) map.set(target, a);
    });
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            links.forEach((l) => l.classList.remove("is-current"));
            const link = map.get(entry.target);
            if (link) link.classList.add("is-current");
          }
        }
      },
      { rootMargin: "-25% 0px -60% 0px", threshold: 0 }
    );
    map.forEach((_, section) => observer.observe(section));
  }

  // Update the live telemetry readout inside the 3D Hero Trust Stack after scans/audits.
  static syncTelemetry({ label, detail, state = "idle" }) {
    const stage = document.querySelector(".prism-stage");
    const stateEl = document.querySelector("#prism-hud-state");
    const detailEl = document.querySelector("#prism-hud-detail");
    if (stage) stage.dataset.state = state;
    if (stateEl && label) stateEl.textContent = label;
    if (detailEl && detail) detailEl.textContent = detail;
  }

  // Trigger GPU scaleX animation on newly rendered risk bars.
  static animateBars(container) {
    if (!container || REDUCED_MOTION()) return;
    const bars = container.querySelectorAll(".risk-fill");
    bars.forEach((bar) => {
      const target = bar.dataset.targetWidth || bar.style.width || "0%";
      bar.style.setProperty("--bar-target", target);
      bar.classList.add("is-animating");
      requestAnimationFrame(() => {
        requestAnimationFrame(() => bar.classList.add("is-filled"));
      });
    });
  }
}
