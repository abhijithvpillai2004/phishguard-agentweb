// Interactive graphics, 3D perspective physics, scroll choreography, and tactile click feedback
// for PhishGuard AgentWeb — Swiss Security Instrument Edition.
// Zero external dependencies, fully offline-safe, GPU-composited, honors prefers-reduced-motion.

const isReducedMotion = () =>
  typeof window !== "undefined" &&
  window.matchMedia &&
  window.matchMedia("(prefers-reduced-motion: reduce)").matches;

const isFinePointer = () =>
  typeof window !== "undefined" &&
  window.matchMedia &&
  window.matchMedia("(hover: hover) and (pointer: fine)").matches;

export class Visuals {
  static init() {
    if (typeof document === "undefined") return;
    Visuals.initScrollProgress();
    Visuals.initHeroMesh();
    Visuals.initPrismTiltAndScroll();
    Visuals.initLayerChips();
    Visuals.initCardTiltAndSpotlight();
    Visuals.initClickRipples();
    Visuals.initScrollReveals();
    Visuals.initSpecCounters();
    Visuals.initNavHighlight();
    Visuals.initPersonaThumb();
  }

  // Ultra-thin 2px scroll progress hairline pinned to the topbar.
  static initScrollProgress() {
    const bar = document.querySelector(".scroll-progress-bar");
    if (!bar) return;
    let ticking = false;
    const update = () => {
      const doc = document.documentElement;
      const max = Math.max(1, doc.scrollHeight - window.innerHeight);
      const pct = Math.min(1, Math.max(0, window.scrollY / max));
      bar.style.transform = `scaleX(${pct.toFixed(4)})`;
      ticking = false;
    };
    window.addEventListener(
      "scroll",
      () => {
        if (!ticking) {
          ticking = true;
          requestAnimationFrame(update);
        }
      },
      { passive: true }
    );
    update();
  }

  // Subtle architectural node-constellation canvas behind the Hero.
  // Responds softly to mouse movement, auto-pauses when scrolled off-screen or reduced motion.
  static initHeroMesh() {
    const canvas = document.querySelector("#hero-mesh");
    const hero = document.querySelector(".hero");
    if (!canvas || !hero || isReducedMotion()) return;

    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let width = 0;
    let height = 0;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);
    let nodes = [];
    let active = true;
    let rafId = null;
    const pointer = { x: -9999, y: -9999, inside: false };

    const buildNodes = () => {
      const count = width < 640 ? 22 : 42;
      nodes = Array.from({ length: count }, (_, i) => ({
        x: ((i * 73.1 + 17) % 100) * 0.01 * width,
        y: ((i * 41.7 + 29) % 100) * 0.01 * height,
        vx: (Math.sin(i * 1.9) * 0.24) + (i % 2 === 0 ? 0.06 : -0.06),
        vy: (Math.cos(i * 2.3) * 0.2) + (i % 3 === 0 ? 0.04 : -0.04),
        r: i % 7 === 0 ? 2.6 : 1.7,
        accent: i % 9 === 0,
      }));
    };

    const resize = () => {
      const rect = hero.getBoundingClientRect();
      width = Math.max(1, Math.round(rect.width));
      height = Math.max(1, Math.round(rect.height));
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = width * dpr;
      canvas.height = height * dpr;
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      buildNodes();
    };

    const draw = () => {
      if (!active) {
        rafId = null;
        return;
      }
      ctx.clearRect(0, 0, width, height);

      const linkDist = width < 640 ? 92 : 124;
      const mouseDist = 150;

      for (const n of nodes) {
        n.x += n.vx;
        n.y += n.vy;
        if (n.x < -10) n.x = width + 10;
        if (n.x > width + 10) n.x = -10;
        if (n.y < -10) n.y = height + 10;
        if (n.y > height + 10) n.y = -10;

        // Soft magnetic repulsion around cursor
        if (pointer.inside) {
          const dx = n.x - pointer.x;
          const dy = n.y - pointer.y;
          const dist = Math.hypot(dx, dy);
          if (dist > 0 && dist < mouseDist) {
            const push = (1 - dist / mouseDist) * 0.65;
            n.x += (dx / dist) * push;
            n.y += (dy / dist) * push;
          }
        }
      }

      // Draw crisp architectural edges
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const d = Math.hypot(a.x - b.x, a.y - b.y);
          if (d < linkDist) {
            const alpha = (1 - d / linkDist) * 0.14;
            ctx.strokeStyle = `rgba(17, 19, 21, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();
          }
        }

        // Emerald tether to active cursor
        if (pointer.inside) {
          const dm = Math.hypot(a.x - pointer.x, a.y - pointer.y);
          if (dm < mouseDist) {
            const alpha = (1 - dm / mouseDist) * 0.34;
            ctx.strokeStyle = `rgba(13, 122, 95, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(pointer.x, pointer.y);
            ctx.stroke();
          }
        }
      }

      // Draw nodes
      for (const n of nodes) {
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fillStyle = n.accent ? "rgba(13, 122, 95, 0.55)" : "rgba(17, 19, 21, 0.24)";
        ctx.fill();
      }

      rafId = requestAnimationFrame(draw);
    };

    resize();
    window.addEventListener("resize", resize, { passive: true });

    if (isFinePointer()) {
      hero.addEventListener(
        "pointermove",
        (e) => {
          const r = hero.getBoundingClientRect();
          pointer.x = e.clientX - r.left;
          pointer.y = e.clientY - r.top;
          pointer.inside = true;
        },
        { passive: true }
      );
      hero.addEventListener("pointerleave", () => {
        pointer.inside = false;
      });
    }

    if ("IntersectionObserver" in window) {
      const obs = new IntersectionObserver(
        (entries) => {
          active = entries[0]?.isIntersecting ?? true;
          if (active && !rafId) rafId = requestAnimationFrame(draw);
        },
        { threshold: 0 }
      );
      obs.observe(hero);
    }

    rafId = requestAnimationFrame(draw);
  }

  // Pointer-reactive 3D tilt + scroll-linked explode spread on the 4-blade Trust Stack.
  static initPrismTiltAndScroll() {
    const stage = document.querySelector(".prism-stage");
    const stack = document.querySelector(".prism-stack");
    const hero = document.querySelector(".hero");
    if (!stage || !stack || isReducedMotion()) return;

    let rafId = null;
    let targetRx = 12;
    let targetRy = -18;
    let curRx = targetRx;
    let curRy = targetRy;

    const stepTilt = () => {
      curRx += (targetRx - curRx) * 0.11;
      curRy += (targetRy - curRy) * 0.11;
      stack.style.setProperty("--rx", `${curRx.toFixed(2)}deg`);
      stack.style.setProperty("--ry", `${curRy.toFixed(2)}deg`);
      if (Math.abs(targetRx - curRx) > 0.05 || Math.abs(targetRy - curRy) > 0.05) {
        rafId = requestAnimationFrame(stepTilt);
      } else {
        rafId = null;
      }
    };

    if (isFinePointer()) {
      stage.addEventListener(
        "pointermove",
        (e) => {
          const rect = stage.getBoundingClientRect();
          const nx = (e.clientX - rect.left) / rect.width - 0.5;
          const ny = (e.clientY - rect.top) / rect.height - 0.5;
          targetRy = -18 + nx * 28;
          targetRx = 12 - ny * 20;
          stage.style.setProperty("--sx", `${((nx + 0.5) * 100).toFixed(1)}%`);
          stage.style.setProperty("--sy", `${((ny + 0.5) * 100).toFixed(1)}%`);
          stack.classList.add("is-interacting");
          if (!rafId) rafId = requestAnimationFrame(stepTilt);
        },
        { passive: true }
      );
      stage.addEventListener("pointerleave", () => {
        targetRx = 12;
        targetRy = -18;
        stack.classList.remove("is-interacting");
        if (!rafId) rafId = requestAnimationFrame(stepTilt);
      });
    }

    // Subtle scroll-linked blade separation (pure GPU CSS var --spread)
    if (hero) {
      let sTick = false;
      const onScroll = () => {
        const h = Math.max(200, hero.offsetHeight);
        const progress = Math.min(1, Math.max(0, window.scrollY / h));
        stack.style.setProperty("--spread", progress.toFixed(3));
        sTick = false;
      };
      window.addEventListener(
        "scroll",
        () => {
          if (!sTick) {
            sTick = true;
            requestAnimationFrame(onScroll);
          }
        },
        { passive: true }
      );
    }
  }

  // Highlight a specific layer inside the 3D Trust Stack + pulse the laser beam on click.
  static initLayerChips() {
    const buttons = document.querySelectorAll("[data-prism-focus]");
    const stack = document.querySelector(".prism-stack");
    const caption = document.querySelector("#prism-caption");
    const stage = document.querySelector(".prism-stage");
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
        if (stage && !isReducedMotion()) {
          stage.classList.remove("is-sweeping");
          void stage.offsetWidth;
          stage.classList.add("is-sweeping");
        }
      });
    });

    // Clicking directly on any 3D blade focuses that layer!
    stack.querySelectorAll(".prism-plane[data-layer]").forEach((plane) => {
      plane.addEventListener("click", () => {
        const layer = plane.dataset.layer;
        const btn = document.querySelector(`[data-prism-focus="${layer}"]`);
        btn?.click();
      });
    });
  }

  // Subtle 3D tilt + cursor-tracking drafting sheen on peer cards & panels (desktop only).
  static initCardTiltAndSpotlight() {
    if (isReducedMotion() || !isFinePointer()) return;

    document.querySelectorAll(".peer-card").forEach((card) => {
      card.addEventListener(
        "pointermove",
        (e) => {
          const r = card.getBoundingClientRect();
          const px = (e.clientX - r.left) / r.width;
          const py = (e.clientY - r.top) / r.height;
          const ry = (px - 0.5) * 6.5;
          const rx = (0.5 - py) * 5.5;
          card.style.setProperty("--card-rx", `${rx.toFixed(2)}deg`);
          card.style.setProperty("--card-ry", `${ry.toFixed(2)}deg`);
          card.style.setProperty("--mx", `${(px * 100).toFixed(1)}%`);
          card.style.setProperty("--my", `${(py * 100).toFixed(1)}%`);
        },
        { passive: true }
      );
      card.addEventListener("pointerleave", () => {
        card.style.setProperty("--card-rx", "0deg");
        card.style.setProperty("--card-ry", "0deg");
      });
    });

    document.querySelectorAll(".panel").forEach((panel) => {
      panel.addEventListener(
        "pointermove",
        (e) => {
          const r = panel.getBoundingClientRect();
          panel.style.setProperty("--pmx", `${(((e.clientX - r.left) / r.width) * 100).toFixed(1)}%`);
          panel.style.setProperty("--pmy", `${(((e.clientY - r.top) / r.height) * 100).toFixed(1)}%`);
        },
        { passive: true }
      );
    });
  }

  // Crisp tactile ripple feedback on button clicks.
  static initClickRipples() {
    if (isReducedMotion()) return;
    document.addEventListener("pointerdown", (e) => {
      const btn = e.target.closest?.(".btn, .persona-btn, .layer-chip");
      if (!btn || btn.disabled) return;
      const rect = btn.getBoundingClientRect();
      const size = Math.max(rect.width, rect.height) * 1.45;
      const ripple = document.createElement("span");
      ripple.className = "click-ripple";
      ripple.style.width = `${size}px`;
      ripple.style.height = `${size}px`;
      ripple.style.left = `${e.clientX - rect.left - size / 2}px`;
      ripple.style.top = `${e.clientY - rect.top - size / 2}px`;
      btn.appendChild(ripple);
      setTimeout(() => ripple.remove(), 520);
    });
  }

  // Progressive section reveal via IntersectionObserver (never hides content without JS / reduced motion).
  static initScrollReveals() {
    const targets = document.querySelectorAll("[data-reveal]");
    if (!targets.length) return;
    if (isReducedMotion() || !("IntersectionObserver" in window)) {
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
      if (rect.top < window.innerHeight * 0.94) {
        el.classList.add("is-visible");
      } else {
        observer.observe(el);
      }
    });
  }

  // Smooth count-up animation for the architectural spec strip metrics.
  static initSpecCounters() {
    const els = document.querySelectorAll("[data-count-to]");
    if (!els.length || isReducedMotion() || !("IntersectionObserver" in window)) return;

    const animate = (el) => {
      const target = Number(el.dataset.countTo);
      const decimals = Number(el.dataset.decimals || 0);
      const suffix = el.dataset.suffix || "";
      const duration = 720;
      const start = performance.now();
      const tick = (now) => {
        const t = Math.min(1, (now - start) / duration);
        const eased = 1 - Math.pow(1 - t, 3);
        const val = target * eased;
        el.textContent = `${val.toFixed(decimals)}${suffix}`;
        if (t < 1) requestAnimationFrame(tick);
      };
      requestAnimationFrame(tick);
    };

    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            animate(entry.target);
            observer.unobserve(entry.target);
          }
        }
      },
      { threshold: 0.4 }
    );
    els.forEach((el) => observer.observe(el));
  }

  // Highlight active navigation link with a sliding underline while scrolling through sections 01-04.
  static initNavHighlight() {
    const nav = document.querySelector(".topbar nav");
    const links = Array.from(document.querySelectorAll('.topbar nav a[href^="#"]'));
    if (!nav || !links.length) return;

    const glider = document.createElement("span");
    glider.className = "nav-glide";
    glider.setAttribute("aria-hidden", "true");
    nav.appendChild(glider);

    let activeLink = links[0];
    const moveGlider = (target = activeLink) => {
      if (!target) return;
      const nr = nav.getBoundingClientRect();
      const lr = target.getBoundingClientRect();
      // Hide gracefully when nav wraps onto multiple rows on small screens
      const firstRowTop = links[0].getBoundingClientRect().top;
      if (Math.abs(lr.top - firstRowTop) > 8 || nr.width === 0) {
        glider.style.opacity = "0";
        return;
      }
      glider.style.opacity = "1";
      glider.style.width = `${lr.width.toFixed(1)}px`;
      glider.style.transform = `translateX(${(lr.left - nr.left).toFixed(1)}px)`;
    };

    const setActive = (link) => {
      if (!link) return;
      activeLink = link;
      links.forEach((l) => l.classList.remove("is-current"));
      link.classList.add("is-current");
      moveGlider(link);
    };

    links.forEach((a) => {
      a.addEventListener("click", () => setActive(a));
      if (isFinePointer()) {
        a.addEventListener("pointerenter", () => moveGlider(a));
      }
    });
    if (isFinePointer()) {
      nav.addEventListener("pointerleave", () => moveGlider(activeLink));
    }
    window.addEventListener("resize", () => moveGlider(activeLink), { passive: true });
    requestAnimationFrame(() => moveGlider(activeLink));

    if (!("IntersectionObserver" in window)) return;
    const map = new Map();
    links.forEach((a) => {
      const target = document.querySelector(a.getAttribute("href"));
      if (target) map.set(target, a);
    });
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries) {
          if (entry.isIntersecting) {
            setActive(map.get(entry.target));
          }
        }
      },
      { rootMargin: "-25% 0px -60% 0px", threshold: 0 }
    );
    map.forEach((_, section) => observer.observe(section));
  }

  // Smooth sliding dark thumb behind the Visitor | Agent / Dev persona switch.
  static initPersonaThumb() {
    const group = document.querySelector(".persona-switch");
    const btns = Array.from(document.querySelectorAll(".persona-switch .persona-btn"));
    if (!group || btns.length < 2) return;

    const thumb = document.createElement("span");
    thumb.className = "persona-thumb";
    thumb.setAttribute("aria-hidden", "true");
    group.prepend(thumb);
    group.classList.add("has-thumb");

    const sync = () => {
      const active = btns.find((b) => b.classList.contains("active")) || btns[0];
      thumb.style.width = `${active.offsetWidth}px`;
      thumb.style.transform = `translateX(${active.offsetLeft - 2}px)`;
    };
    window.addEventListener("resize", sync, { passive: true });
    Visuals._syncPersonaThumb = sync;
    requestAnimationFrame(sync);
  }

  static syncPersonaThumb() {
    if (typeof Visuals._syncPersonaThumb === "function") {
      requestAnimationFrame(Visuals._syncPersonaThumb);
    }
  }

  // Live 4-step pipeline readout inside 02 Auditor.
  static setAuditPipeline(state = "idle", activeStep = 0) {
    const pipe = document.querySelector("#audit-pipeline");
    if (!pipe) return;
    pipe.dataset.state = state;
    pipe.querySelectorAll("[data-pipe-step]").forEach((el) => {
      const n = Number(el.dataset.pipeStep);
      el.classList.remove("is-active", "is-done", "is-warn", "is-danger");
      if (state === "running") {
        if (n < activeStep) el.classList.add("is-done");
        else if (n === activeStep) el.classList.add("is-active");
      } else if (state === "safe") {
        el.classList.add("is-done");
      } else if (state === "warn") {
        el.classList.add(n < 4 ? "is-done" : "is-warn");
      } else if (state === "danger") {
        el.classList.add(n < 4 ? "is-done" : "is-danger");
      }
    });
  }

  // Update the live telemetry readout & trigger a laser sweep inside the 3D Trust Stack.
  static syncTelemetry({ label, detail, state = "idle" }) {
    const stage = document.querySelector(".prism-stage");
    const stateEl = document.querySelector("#prism-hud-state");
    const detailEl = document.querySelector("#prism-hud-detail");
    const bar = document.querySelector(".scroll-progress-bar");
    if (stage) {
      stage.dataset.state = state;
      if (!isReducedMotion()) {
        stage.classList.remove("is-sweeping");
        void stage.offsetWidth;
        stage.classList.add("is-sweeping");
      }
    }
    if (bar) bar.dataset.state = state;
    if (stateEl && label) stateEl.textContent = label;
    if (detailEl && detail) detailEl.textContent = detail;
  }

  // Animate newly rendered risk bars + radial SVG arc gauges on GPU.
  static animateResults(container) {
    if (!container) return;
    const bars = container.querySelectorAll(".risk-fill");
    const arcs = container.querySelectorAll(".gauge-arc[data-offset]");

    if (isReducedMotion()) {
      arcs.forEach((arc) => {
        arc.style.strokeDashoffset = arc.dataset.offset;
      });
      return;
    }

    bars.forEach((bar) => {
      bar.classList.add("is-animating");
      requestAnimationFrame(() => {
        requestAnimationFrame(() => bar.classList.add("is-filled"));
      });
    });

    arcs.forEach((arc) => {
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          arc.style.strokeDashoffset = arc.dataset.offset;
        });
      });
    });
  }

  static triggerScanPulse(formSelector, active) {
    const form = document.querySelector(formSelector);
    if (!form) return;
    form.classList.toggle("is-scanning", Boolean(active));
  }
}
