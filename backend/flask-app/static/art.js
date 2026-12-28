(() => {
  const BG_COLOR = "#0b0e14";
  const canvas = document.getElementById("artCanvas");
  const ctx = canvas.getContext("2d");

  const connBadge = document.getElementById("connBadge");
  const errorBanner = document.getElementById("errorBanner");
  const togglePauseBtn = document.getElementById("togglePauseBtn");
  const toggleFadeBtn = document.getElementById("toggleFadeBtn");
  const toggleLabelsBtn = document.getElementById("toggleLabelsBtn");
  const clearBtn = document.getElementById("clearBtn");
  const exportBtn = document.getElementById("exportBtn");
  const legendPanel = document.getElementById("legendPanel");
  const toggleLegendBtn = document.getElementById("toggleLegendBtn");
  const statEvents = document.getElementById("statEvents");
  const statBytes = document.getElementById("statBytes");
  const statRate = document.getElementById("statRate");
  const lastEventEl = document.getElementById("lastEvent");
  const sourceButtons = Array.from(document.querySelectorAll(".source-btn"));

  const state = {
    source: (window.PINGART_INITIAL && window.PINGART_INITIAL.source) || "connections",
    paused: false,
    fadeTrails: false,
    showLabels: false,
    eventCount: 0,
    totalBytes: 0,
    recentTimestamps: [],
    lastByCategory: Object.create(null),
    stream: null,
    width: 0,
    height: 0,
  };

  function setBadge(text, variant) {
    connBadge.textContent = text;
    connBadge.className = variant ? `badge ${variant}` : "badge";
  }

  function showError(message) {
    if (!message) {
      errorBanner.hidden = true;
      errorBanner.textContent = "";
      return;
    }
    errorBanner.textContent = message;
    errorBanner.hidden = false;
  }

  function updateSourceButtons(activeSource) {
    state.source = activeSource;
    sourceButtons.forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.source === activeSource);
    });
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }

  function resizeCanvas() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const prevWidth = state.width;
    const prevHeight = state.height;

    let snapshot = null;
    if (prevWidth > 0 && prevHeight > 0) {
      snapshot = document.createElement("canvas");
      snapshot.width = canvas.width;
      snapshot.height = canvas.height;
      snapshot.getContext("2d").drawImage(canvas, 0, 0);
    }

    state.width = window.innerWidth;
    state.height = window.innerHeight;
    canvas.width = Math.floor(state.width * dpr);
    canvas.height = Math.floor(state.height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    fillBackground();
    if (snapshot) {
      ctx.drawImage(snapshot, 0, 0, prevWidth, prevHeight, 0, 0, state.width, state.height);
    }
  }

  function fillBackground() {
    ctx.save();
    ctx.globalAlpha = 1;
    ctx.fillStyle = BG_COLOR;
    ctx.fillRect(0, 0, state.width, state.height);
    ctx.restore();
  }

  function hexToRgba(hex, alpha) {
    const clean = (hex || "#94a3b8").replace("#", "");
    const value = parseInt(clean, 16);
    const r = (value >> 16) & 255;
    const g = (value >> 8) & 255;
    const b = value & 255;
    return `rgba(${r}, ${g}, ${b}, ${alpha})`;
  }

  // Place shapes across the canvas with gentle clustering by TCP category.
  function pickPosition(ev) {
    const margin = 76;
    const usableW = Math.max(200, state.width - margin * 2);
    const usableH = Math.max(200, state.height - margin * 2);

    // Deterministic anchor point per port/category
    const seed = (ev.service_port || 0) * 2654435761;
    const angle = ((seed >>> 0) % 360) * (Math.PI / 180);
    const ringFactor = 0.24 + (((ev.service_port || 1) % 7) / 18);

    const anchorX = state.width * 0.5 + Math.cos(angle) * usableW * ringFactor * 0.7;
    const anchorY = state.height * 0.52 + Math.sin(angle) * usableH * ringFactor * 0.7;

    // Blend anchor with wide randomness so pieces stay organic and balanced
    const x = Math.max(margin, Math.min(state.width - margin,
      anchorX * 0.42 + (margin + Math.random() * usableW) * 0.58
    ));
    const y = Math.max(margin, Math.min(state.height - margin,
      anchorY * 0.42 + (margin + Math.random() * usableH) * 0.58
    ));

    return { x, y };
  }

  function drawRoundedSquare(x, y, size, rotation) {
    const half = size * 0.85;
    const r = Math.min(8, half * 0.28);
    ctx.save();
    ctx.translate(x, y);
    ctx.rotate(rotation);
    ctx.beginPath();
    ctx.moveTo(-half + r, -half);
    ctx.lineTo(half - r, -half);
    ctx.quadraticCurveTo(half, -half, half, -half + r);
    ctx.lineTo(half, half - r);
    ctx.quadraticCurveTo(half, half, half - r, half);
    ctx.lineTo(-half + r, half);
    ctx.quadraticCurveTo(-half, half, -half, half - r);
    ctx.lineTo(-half, -half + r);
    ctx.quadraticCurveTo(-half, -half, -half + r, -half);
    ctx.closePath();
    ctx.fill();
    ctx.stroke();
    ctx.restore();
  }

  function drawPolygon(x, y, radius, sides, rotation) {
    ctx.save();
    ctx.translate(x, y);
    ctx.rotate(rotation);
    ctx.beginPath();
    for (let i = 0; i < sides; i += 1) {
      const a = (i / sides) * Math.PI * 2 - Math.PI / 2;
      const px = Math.cos(a) * radius;
      const py = Math.sin(a) * radius;
      if (i === 0) ctx.moveTo(px, py);
      else ctx.lineTo(px, py);
    }
    ctx.closePath();
    ctx.fill();
    ctx.stroke();
    ctx.restore();
  }

  function drawEvent(ev) {
    const { x, y } = pickPosition(ev);
    const sizeNorm = Math.min(1, Math.max(0, (ev.size - 40) / 1460));
    const radius = 11 + Math.sqrt(sizeNorm) * 44;
    const rotation = (Math.random() - 0.5) * Math.PI * 0.7;

    // Subtle filament linking consecutive events of the same traffic category
    const prev = state.lastByCategory[ev.category];
    if (prev && Math.hypot(x - prev.x, y - prev.y) < 340) {
      ctx.save();
      ctx.beginPath();
      ctx.moveTo(prev.x, prev.y);
      ctx.lineTo(x, y);
      ctx.strokeStyle = hexToRgba(ev.color, 0.14);
      ctx.lineWidth = 1;
      ctx.stroke();
      ctx.restore();
    }
    state.lastByCategory[ev.category] = { x, y };

    ctx.save();
    ctx.fillStyle = hexToRgba(ev.color, 0.28);
    ctx.strokeStyle = hexToRgba(ev.color, 0.88);
    ctx.lineWidth = 2;
    ctx.shadowColor = hexToRgba(ev.color, 0.45);
    ctx.shadowBlur = 14;

    switch (ev.shape) {
      case "ring":
        ctx.beginPath();
        ctx.arc(x, y, radius, 0, Math.PI * 2);
        ctx.lineWidth = 2.6;
        ctx.stroke();
        break;

      case "double_ring":
        ctx.beginPath();
        ctx.arc(x, y, radius, 0, Math.PI * 2);
        ctx.lineWidth = 2.2;
        ctx.stroke();
        ctx.beginPath();
        ctx.arc(x, y, Math.max(4, radius * 0.56), 0, Math.PI * 2);
        ctx.fillStyle = hexToRgba(ev.color, 0.18);
        ctx.fill();
        ctx.stroke();
        break;

      case "square":
        drawRoundedSquare(x, y, radius, rotation);
        break;

      case "triangle":
        drawPolygon(x, y, radius * 1.1, 3, rotation);
        break;

      case "diamond":
        drawPolygon(x, y, radius * 1.05, 4, 0);
        break;

      case "hexagon":
        drawPolygon(x, y, radius * 1.05, 6, Math.PI / 6);
        break;

      case "circle":
      default:
        ctx.beginPath();
        ctx.arc(x, y, radius, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
        break;
    }
    ctx.restore();

    if (state.showLabels) {
      ctx.save();
      ctx.font = '11px ui-monospace, SFMono-Regular, Menlo, monospace';
      ctx.fillStyle = hexToRgba(ev.color, 0.92);
      ctx.fillText(`:${ev.service_port} ${ev.flag}`, x + radius + 6, y + 4);
      ctx.restore();
    }
  }

  function recordStats(ev) {
    state.eventCount += 1;
    state.totalBytes += ev.size || 0;
    const now = performance.now();
    state.recentTimestamps.push(now);
    const cutoff = now - 5000;
    while (state.recentTimestamps.length && state.recentTimestamps[0] < cutoff) {
      state.recentTimestamps.shift();
    }
    const rate = state.recentTimestamps.length / 5;

    statEvents.textContent = String(state.eventCount);
    statBytes.textContent = formatBytes(state.totalBytes);
    statRate.textContent = `${rate.toFixed(1)}/s`;
    lastEventEl.innerHTML =
      `<strong style="color:${ev.color}">${ev.category_label}</strong> · ` +
      `port <strong>${ev.service_port}</strong> · ${ev.flag} (${ev.shape})<br>` +
      `${ev.src_ip}:${ev.src_port} → ${ev.dst_ip}:${ev.dst_port} · ${ev.size} B`;
  }

  function handleIncomingEvent(ev) {
    if (state.paused) return;
    drawEvent(ev);
    recordStats(ev);
  }

  function fadeLoop() {
    if (state.fadeTrails && !state.paused) {
      ctx.save();
      ctx.globalAlpha = 1;
      ctx.fillStyle = "rgba(11, 14, 20, 0.035)";
      ctx.fillRect(0, 0, state.width, state.height);
      ctx.restore();
    }
    requestAnimationFrame(fadeLoop);
  }

  async function seedSnapshot() {
    try {
      const res = await fetch("/api/snapshot?limit=24");
      if (!res.ok) return;
      const data = await res.json();
      if (data.source) updateSourceButtons(data.source);
      showError(data.last_error);
      (data.events || []).forEach((ev) => handleIncomingEvent(ev));
    } catch (_) {
      // SSE will connect shortly anyway.
    }
  }

  function connectStream() {
    if (state.stream) {
      state.stream.close();
      state.stream = null;
    }
    const es = new EventSource("/api/stream");
    state.stream = es;

    es.onopen = () => {
      if (!state.paused) setBadge(`Live · ${state.source}`, "live");
    };

    es.onmessage = (msg) => {
      try {
        const ev = JSON.parse(msg.data);
        handleIncomingEvent(ev);
      } catch (_) {
        // Ignore malformed payloads.
      }
    };

    es.addEventListener("status", (msg) => {
      try {
        const status = JSON.parse(msg.data);
        if (status.source) updateSourceButtons(status.source);
        showError(status.last_error);
        if (status.last_error) {
          setBadge("Attention", "error");
        } else if (state.paused) {
          setBadge("Paused", "paused");
        } else {
          setBadge(`Live · ${status.source}`, "live");
        }
      } catch (_) {
        // Ignore malformed payloads.
      }
    });

    es.onerror = () => {
      setBadge("Reconnecting…", "error");
    };
  }

  async function switchSource(source) {
    try {
      const res = await fetch("/api/source", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ source }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        showError(data.error || "Could not switch traffic source.");
        return;
      }
      updateSourceButtons(data.source);
      showError(data.last_error);
      state.lastByCategory = Object.create(null);
      if (!state.paused) {
        setBadge(`Live · ${data.source}`, "live");
      }
    } catch (err) {
      showError(`Network error switching source: ${err.message}`);
    }
  }

  // Event bindings
  sourceButtons.forEach((btn) => {
    btn.addEventListener("click", () => switchSource(btn.dataset.source));
  });

  togglePauseBtn.addEventListener("click", () => {
    state.paused = !state.paused;
    togglePauseBtn.textContent = state.paused ? "Resume" : "Pause";
    togglePauseBtn.classList.toggle("active", state.paused);
    setBadge(state.paused ? "Paused" : `Live · ${state.source}`, state.paused ? "paused" : "live");
  });

  toggleFadeBtn.addEventListener("click", () => {
    state.fadeTrails = !state.fadeTrails;
    toggleFadeBtn.textContent = state.fadeTrails ? "Fade: On" : "Fade: Off";
    toggleFadeBtn.classList.toggle("active", state.fadeTrails);
  });

  toggleLabelsBtn.addEventListener("click", () => {
    state.showLabels = !state.showLabels;
    toggleLabelsBtn.textContent = state.showLabels ? "Labels: On" : "Labels: Off";
    toggleLabelsBtn.classList.toggle("active", state.showLabels);
  });

  clearBtn.addEventListener("click", async () => {
    fillBackground();
    state.lastByCategory = Object.create(null);
    state.eventCount = 0;
    state.totalBytes = 0;
    state.recentTimestamps = [];
    statEvents.textContent = "0";
    statBytes.textContent = "0 B";
    statRate.textContent = "0/s";
    lastEventEl.textContent = "Canvas cleared — waiting for TCP traffic…";
    try {
      await fetch("/api/reset", { method: "POST" });
    } catch (_) {
      // Safe to ignore if offline.
    }
  });

  exportBtn.addEventListener("click", () => {
    const link = document.createElement("a");
    const stamp = new Date().toISOString().replace(/[:.]/g, "-");
    link.download = `pingart-${state.source}-${stamp}.png`;
    link.href = canvas.toDataURL("image/png");
    link.click();
  });

  toggleLegendBtn.addEventListener("click", () => {
    const collapsed = legendPanel.classList.toggle("collapsed");
    toggleLegendBtn.textContent = collapsed ? "+" : "−";
    toggleLegendBtn.setAttribute("aria-expanded", String(!collapsed));
  });

  window.addEventListener("resize", resizeCanvas);

  // Boot
  updateSourceButtons(state.source);
  resizeCanvas();
  requestAnimationFrame(fadeLoop);
  seedSnapshot().finally(connectStream);
})();
