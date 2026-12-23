/* QShield mobile-first PWA controller */
(function () {
  "use strict";

  const LOCAL_HISTORY_KEY = "qshield_history_v1";
  let apiOnline = false;
  let cameraStream = null;
  let cameraTimer = null;
  let currentHistoryFilter = "ALL";
  let historyCache = [];

  const QR_SAMPLES = [
    {
      name: "Official GitHub",
      badge: "safe",
      badgeText: "Safe URL",
      payload: "https://github.com/security"
    },
    {
      name: "Verified Merchant UPI",
      badge: "safe",
      badgeText: "Valid UPI",
      payload: "upi://pay?pa=cafe.roast@okaxis&pn=Roast%20Cafe&mc=5812&cu=INR&am=180"
    },
    {
      name: "Shortened Link QR",
      badge: "warn",
      badgeText: "Caution",
      payload: "https://bit.ly/3parking-pay"
    },
    {
      name: "Fake SBI KYC Phish",
      badge: "danger",
      badgeText: "Fake QR",
      payload: "https://onlinesbi-kyc-update.xyz/login/otp"
    },
    {
      name: "Scam Refund UPI Trap",
      badge: "danger",
      badgeText: "UPI Scam",
      payload: "upi://pay?pa=helpdesk-kyc@ybl&pn=Bank%20Refund&am=14999&tn=Receive%20Cashback"
    },
    {
      name: "Open Rogue Wi-Fi",
      badge: "warn",
      badgeText: "Unsafe Wi-Fi",
      payload: "WIFI:T:nopass;S:Free_Airport_5G;;"
    }
  ];

  // Utility helpers
  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.remove("show"), 2600);
  }

  function colorForVerdict(verdict) {
    if (verdict === "MALICIOUS") return "#DC2626";
    if (verdict === "SUSPICIOUS") return "#D97706";
    return "#059669";
  }

  function formatTime(iso) {
    try {
      return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    } catch (_) {
      return "";
    }
  }

  // Navigation
  function switchTab(tab) {
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.toggle("active", p.id === `panel-${tab}`));
    document.querySelectorAll(".nav-tab, .mobile-tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    if (tab !== "qr") stopCamera();
    if (tab === "history") loadHistory();
    if (tab === "spec") loadSpec();
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  document.querySelectorAll("[data-tab], [data-nav]").forEach((el) => {
    el.addEventListener("click", (e) => {
      e.preventDefault();
      switchTab(el.dataset.tab || el.dataset.nav);
    });
  });

  // API health check
  async function checkApiHealth() {
    const badge = document.getElementById("api-status");
    const text = document.getElementById("api-status-text");
    try {
      const res = await fetch("/api/health", { cache: "no-store" });
      if (res.ok) {
        const data = await res.json();
        apiOnline = true;
        badge.classList.add("online");
        text.textContent = `API Online · v${data.version}`;
        return;
      }
    } catch (_) {}
    apiOnline = false;
    badge.classList.remove("online");
    text.textContent = "Offline Mode";
  }

  // Local history persistence
  function getLocalHistory() {
    try {
      return JSON.parse(localStorage.getItem(LOCAL_HISTORY_KEY) || "[]");
    } catch (_) {
      return [];
    }
  }

  function pushLocalHistory(res, source) {
    const items = getLocalHistory();
    items.unshift({
      input: (res.input || "").slice(0, 240),
      payload_type: res.payload_type,
      score: res.score,
      verdict: res.verdict,
      label: res.label,
      source,
      checked_at: res.checked_at || new Date().toISOString()
    });
    localStorage.setItem(LOCAL_HISTORY_KEY, JSON.stringify(items.slice(0, 120)));
  }

  // Run scan (remote API if online, instant local fallback if offline)
  async function runScan(rawInput, source = "web", deepCheck = false) {
    const value = (rawInput || "").trim();
    if (!value) {
      showToast("Paste a URL or QR payload first");
      return null;
    }

    if (apiOnline) {
      try {
        const resp = await fetch("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ input: value, source, deep_check: deepCheck })
        });
        if (resp.ok) {
          const data = await resp.json();
          pushLocalHistory(data, source);
          return data;
        }
      } catch (_) {}
    }

    const local = window.QShieldAnalyzer.analyzeUrl(value);
    local.source = `${source} (offline)`;
    local.network = { checked: false };
    pushLocalHistory(local, source);
    return local;
  }

  // Render rich verdict result card
  function renderResult(containerId, res) {
    const container = document.getElementById(containerId);
    if (!res) {
      container.innerHTML = "";
      return;
    }
    const strokeColor = colorForVerdict(res.verdict);
    const radius = 32;
    const circumference = 2 * Math.PI * radius;
    const offset = circumference * (1 - Math.min(100, Math.max(0, res.score)) / 100);

    // Parsed structured metadata (UPI / Wi-Fi / URL / Network)
    const metaCards = [];
    if (res.payload_type === "UPI_PAYMENT" && res.parsed_details) {
      const d = res.parsed_details;
      if (d.pa) metaCards.push(["Payee UPI ID", d.pa]);
      if (d.pn) metaCards.push(["Payee Name", d.pn]);
      if (d.am) metaCards.push(["Amount", `${d.cu || "INR"} ${d.am}`]);
      metaCards.push(["Merchant Code", d.mc || "None (Personal)"]);
      if (d.tn) metaCards.push(["Note", d.tn]);
    } else if (res.payload_type === "WIFI" && res.parsed_details) {
      const d = res.parsed_details;
      metaCards.push(["SSID", d.ssid || "Hidden"]);
      metaCards.push(["Security", d.auth]);
      metaCards.push(["Hidden Network", d.hidden ? "Yes" : "No"]);
    } else if (res.host) {
      metaCards.push(["Registrable Domain", res.registrable_domain || res.host]);
      metaCards.push(["Protocol", (res.scheme || "").toUpperCase()]);
    }

    const net = res.network || {};
    if (net.checked) {
      if (net.ssrf_blocked) {
        metaCards.push(["Remote Probe", "Blocked (Private IP)"]);
      } else {
        metaCards.push(["DNS", net.dns_resolved ? `Resolved (${(net.resolved_ips || [])[0] || "OK"})` : "Failed"]);
        if (net.tls && net.tls.checked) {
          metaCards.push(["TLS Cert", net.tls.valid ? `Valid (${net.tls.days_remaining ?? "?"}d left)` : "Invalid"]);
        }
        if (net.redirects && net.redirects.length) {
          metaCards.push(["Redirects", `${net.redirects.length} hop(s)`]);
        }
      }
    }

    const signalsHtml = (res.signals && res.signals.length)
      ? res.signals.map((s) => `
          <div class="signal-row ${esc(s.severity || "low")}">
            <div>
              <div class="signal-title">${esc(s.title)}</div>
              <div class="signal-detail">${esc(s.detail)}</div>
            </div>
            <span class="signal-weight">${s.weight > 0 ? `+${s.weight}` : "OK"}</span>
          </div>
        `).join("")
      : `<div class="signal-row info"><div><div class="signal-title">No risk signals triggered</div><div class="signal-detail">Passed all lexical, structural, homograph, and payload checks.</div></div><span class="signal-weight">0</span></div>`;

    const redirectHtml = (net.redirects && net.redirects.length)
      ? `<div>
          <h3 class="section-label">Redirect chain (${net.redirects.length} hop${net.redirects.length > 1 ? "s" : ""})</h3>
          <div class="target-box" style="flex-direction:column;align-items:flex-start;gap:4px;">
            ${net.redirects.map((r) => `<div><span class="muted">${esc(r.status)}</span> ${esc(r.from)} → <strong>${esc(r.to)}</strong></div>`).join("")}
          </div>
        </div>`
      : "";

    const recsHtml = (res.recommendations || []).map((r) => `<li>${esc(r)}</li>`).join("");

    container.innerHTML = `
      <div class="result-card">
        <div class="result-banner ${esc(res.verdict)}">
          <div class="verdict-left">
            <div class="gauge" aria-label="Risk score ${res.score} out of 100">
              <svg width="78" height="78" viewBox="0 0 78 78">
                <circle class="gauge-bg" cx="39" cy="39" r="${radius}" />
                <circle class="gauge-fg" cx="39" cy="39" r="${radius}"
                  stroke="${strokeColor}"
                  stroke-dasharray="${circumference.toFixed(1)}"
                  stroke-dashoffset="${offset.toFixed(1)}" />
              </svg>
              <div class="gauge-center">
                <span class="gauge-score">${esc(res.score)}</span>
                <span class="gauge-unit">/ 100</span>
              </div>
            </div>
            <div class="verdict-info">
              <span class="verdict-tag">${esc(res.verdict)}</span>
              <h2 class="verdict-title">${esc(res.label)}</h2>
              <p class="verdict-summary">${esc(res.summary)}</p>
            </div>
          </div>
          <div class="verdict-meta">
            <span>Type: <strong>${esc(res.payload_type)}</strong></span>
            <span>${esc(res.scan_time_ms ?? 0)} ms</span>
          </div>
        </div>

        <div class="result-body">
          <div class="target-box">
            <span>${esc(res.input)}</span>
            <button type="button" class="btn btn-secondary btn-sm copy-target-btn" data-copy="${esc(res.input)}">Copy</button>
          </div>

          ${metaCards.length ? `<div class="kv-grid">${metaCards.map(([k, v]) => `<div class="kv-item"><div class="kv-label">${esc(k)}</div><div class="kv-val">${esc(v)}</div></div>`).join("")}</div>` : ""}

          ${redirectHtml}

          <div>
            <h3 class="section-label">Detection signals (${res.signals ? res.signals.length : 0})</h3>
            <div class="signal-list">${signalsHtml}</div>
          </div>

          ${recsHtml ? `<div><h3 class="section-label">Recommended action</h3><ul class="rec-list">${recsHtml}</ul></div>` : ""}
        </div>
      </div>
    `;

    container.querySelectorAll(".copy-target-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        navigator.clipboard?.writeText(btn.dataset.copy).then(() => showToast("Copied to clipboard"));
      });
    });
  }

  // URL scanner form
  const urlInput = document.getElementById("url-input");
  const deepCheckToggle = document.getElementById("deep-check-toggle");
  const scanBtn = document.getElementById("scan-submit-btn");

  document.getElementById("url-scan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    scanBtn.disabled = true;
    scanBtn.textContent = "Scanning…";
    try {
      const res = await runScan(urlInput.value, "web_scanner", deepCheckToggle.checked);
      renderResult("scan-result-container", res);
    } finally {
      scanBtn.disabled = false;
      scanBtn.textContent = "Check URL";
    }
  });

  document.getElementById("paste-btn").addEventListener("click", async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        urlInput.value = text.trim();
        showToast("Pasted from clipboard");
      } else {
        showToast("Clipboard is empty");
      }
    } catch (_) {
      showToast("Clipboard access blocked — paste manually");
    }
  });

  document.querySelectorAll("[data-sample]").forEach((chip) => {
    chip.addEventListener("click", async () => {
      urlInput.value = chip.dataset.sample;
      const res = await runScan(chip.dataset.sample, "sample_url", false);
      renderResult("scan-result-container", res);
    });
  });

  // QR Gallery (genuine scannable ISO/IEC 18004 SVGs)
  function renderQrGallery() {
    const gallery = document.getElementById("qr-gallery");
    gallery.innerHTML = QR_SAMPLES.map((item, idx) => `
      <div class="qr-sample" data-qr-idx="${idx}" tabindex="0" role="button" aria-label="Scan sample QR ${esc(item.name)}">
        <div class="qr-sample-svg">${window.QShieldQR.renderQrSvg(item.payload, 132, 3)}</div>
        <div class="qr-sample-name">${esc(item.name)}</div>
        <span class="qr-sample-badge ${esc(item.badge)}">${esc(item.badgeText)}</span>
      </div>
    `).join("");

    gallery.querySelectorAll(".qr-sample").forEach((card) => {
      const run = async () => {
        const sample = QR_SAMPLES[Number(card.dataset.qrIdx)];
        document.getElementById("qr-tamper-container").innerHTML = "";
        const res = await runScan(sample.payload, "qr_sample", false);
        renderResult("qr-result-container", res);
        showToast(`Decoded: ${sample.name}`);
      };
      card.addEventListener("click", run);
      card.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); run(); } });
    });
  }

  // QR decode via native BarcodeDetector (Android Chrome/Edge/etc.)
  async function tryDecodeQrFromSource(source) {
    if (!("BarcodeDetector" in window)) return null;
    try {
      const detector = new window.BarcodeDetector({ formats: ["qr_code"] });
      const codes = await detector.detect(source);
      return codes && codes.length ? codes[0].rawValue : null;
    } catch (_) {
      return null;
    }
  }

  function renderTamperReport(info) {
    const box = document.getElementById("qr-tamper-container");
    if (!info) {
      box.innerHTML = "";
      return;
    }
    const statusLabel = info.status === "TAMPER_SUSPECTED"
      ? "Tampering Suspected"
      : info.status === "CAUTION"
        ? "Image Caution"
        : info.status === "CLEAN"
          ? "Clean Visual Structure"
          : "No QR Pattern Found";

    const sigs = (info.signals || []).map((s) =>
      `<div style="font-size:0.8rem;margin-top:5px;">• <strong>${esc(s.title)}</strong> (+${s.weight}): ${esc(s.detail)}</div>`
    ).join("");

    box.innerHTML = `
      <div class="tamper-box ${esc(info.status)}">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
          <strong style="font-size:0.88rem;">Visual Tamper Check: ${esc(statusLabel)}</strong>
          <span class="mono" style="font-size:0.78rem;font-weight:700;">Score ${esc(info.tamper_score)}/100</span>
        </div>
        <div style="font-size:0.82rem;color:var(--ink-secondary);margin-top:4px;">${esc(info.summary)}</div>
        ${sigs}
        <div class="muted mono" style="font-size:0.73rem;margin-top:8px;">${esc(info.dimensions)} · ${esc(info.format)} · contrast ${esc(info.metrics?.contrast_stddev ?? "-")}</div>
      </div>
    `;
  }

  async function handleQrFile(file) {
    if (!file) return;
    const previewRow = document.getElementById("qr-preview-row");
    const previewImg = document.getElementById("qr-preview-img");
    const previewName = document.getElementById("qr-preview-name");
    const previewStatus = document.getElementById("qr-preview-status");

    previewRow.classList.add("active");
    previewName.textContent = file.name;
    previewStatus.textContent = "Decoding & running visual tamper inspection…";
    previewImg.src = URL.createObjectURL(file);

    // 1. Visual tamper check via backend API
    if (apiOnline) {
      const form = new FormData();
      form.append("file", file);
      fetch("/api/inspect-qr-image", { method: "POST", body: form })
        .then((r) => (r.ok ? r.json() : null))
        .then((data) => renderTamperReport(data))
        .catch(() => renderTamperReport(null));
    }

    // 2. Decode QR content using BarcodeDetector
    const imgEl = new Image();
    imgEl.onload = async () => {
      const decoded = await tryDecodeQrFromSource(imgEl);
      if (decoded) {
        previewStatus.textContent = `Decoded payload (${decoded.length} chars)`;
        const res = await runScan(decoded, "qr_upload", deepCheckToggle.checked);
        renderResult("qr-result-container", res);
        showToast("QR decoded & scanned!");
      } else if (!("BarcodeDetector" in window)) {
        previewStatus.textContent = "Tamper check complete. Browser lacks built-in BarcodeDetector — use Android Chrome or paste payload in URL Scanner.";
        showToast("Visual check done (use Chrome/Android for auto-decode)");
      } else {
        previewStatus.textContent = "No readable QR code found in image — try closer framing or higher contrast.";
      }
    };
    imgEl.src = previewImg.src;
  }

  const dropzone = document.getElementById("qr-dropzone");
  const qrFileInput = document.getElementById("qr-file-input");

  dropzone.addEventListener("click", () => qrFileInput.click());
  dropzone.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); qrFileInput.click(); } });
  qrFileInput.addEventListener("change", () => handleQrFile(qrFileInput.files[0]));

  ["dragenter", "dragover"].forEach((ev) => {
    dropzone.addEventListener(ev, (e) => { e.preventDefault(); dropzone.classList.add("dragover"); });
  });
  ["dragleave", "drop"].forEach((ev) => {
    dropzone.addEventListener(ev, (e) => { e.preventDefault(); dropzone.classList.remove("dragover"); });
  });
  dropzone.addEventListener("drop", (e) => {
    const file = e.dataTransfer?.files?.[0];
    if (file) handleQrFile(file);
  });

  // Live camera QR scanner
  const startCamBtn = document.getElementById("start-camera-btn");
  const stopCamBtn = document.getElementById("stop-camera-btn");
  const camBox = document.getElementById("camera-box");
  const camVideo = document.getElementById("camera-video");

  function stopCamera() {
    clearInterval(cameraTimer);
    cameraTimer = null;
    if (cameraStream) {
      cameraStream.getTracks().forEach((t) => t.stop());
      cameraStream = null;
    }
    camBox.classList.remove("active");
    startCamBtn.style.display = "";
    stopCamBtn.style.display = "none";
  }

  startCamBtn.addEventListener("click", async () => {
    if (!navigator.mediaDevices?.getUserMedia) {
      showToast("Camera API unavailable in this browser");
      return;
    }
    try {
      cameraStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: "environment" } } });
      camVideo.srcObject = cameraStream;
      await camVideo.play();
      camBox.classList.add("active");
      startCamBtn.style.display = "none";
      stopCamBtn.style.display = "";

      if (!("BarcodeDetector" in window)) {
        showToast("Live auto-decode requires Android Chrome/Edge (BarcodeDetector)");
        return;
      }
      cameraTimer = setInterval(async () => {
        if (camVideo.readyState < 2) return;
        const decoded = await tryDecodeQrFromSource(camVideo);
        if (decoded) {
          stopCamera();
          const res = await runScan(decoded, "qr_camera", false);
          renderResult("qr-result-container", res);
          showToast("QR scanned from camera!");
        }
      }, 350);
    } catch (err) {
      showToast("Camera permission denied or unavailable");
    }
  });

  stopCamBtn.addEventListener("click", stopCamera);

  // Phone setup dynamic snippets
  function initPhoneSetup() {
    const origin = window.location.origin;
    const bm = `javascript:(()=>{window.open('${origin}/?url='+encodeURIComponent(location.href),'_blank');})();`;
    document.getElementById("bookmarklet-code").textContent = bm;
    document.getElementById("copy-bookmarklet-btn").addEventListener("click", () => {
      navigator.clipboard?.writeText(bm).then(() => showToast("Bookmarklet copied!"));
    });

    const curl = `curl -X POST ${origin}/api/scan \\\n  -H "Content-Type: application/json" \\\n  -d '{"input":"https://paypa1-secure.xyz/login","source":"phone","deep_check":false}'`;
    document.getElementById("curl-example").textContent = curl;
    document.getElementById("copy-curl-btn").addEventListener("click", () => {
      navigator.clipboard?.writeText(curl).then(() => showToast("curl command copied!"));
    });
  }

  // Spec tab loader
  async function loadSpec() {
    const tbody = document.getElementById("spec-rules-body");
    const stats = document.getElementById("spec-stats");
    let spec = null;
    try {
      const r = await fetch("/api/spec");
      if (r.ok) spec = await r.json();
    } catch (_) {}

    if (!spec) {
      stats.innerHTML = `<div class="stat-card"><div class="stat-label">Mode</div><div class="stat-num">Offline</div></div>`;
      tbody.innerHTML = `<tr><td colspan="4" class="empty-state">Connect to the QShield backend server to load the live specification table, or view <code>SPECIFICATION.md</code>.</td></tr>`;
      return;
    }

    stats.innerHTML = `
      <div class="stat-card"><div class="stat-label">Detection Rules</div><div class="stat-num">${spec.rules.length}</div></div>
      <div class="stat-card"><div class="stat-label">Protected Brands</div><div class="stat-num">${spec.protected_brands_count}</div></div>
      <div class="stat-card"><div class="stat-label">Trusted Allowlist</div><div class="stat-num safe">${spec.trusted_domains_count}</div></div>
      <div class="stat-card"><div class="stat-label">High-Risk TLDs</div><div class="stat-num danger">${spec.high_risk_tlds.length}</div></div>
    `;

    tbody.innerHTML = spec.rules.map((r) => `
      <tr>
        <td class="mono" style="font-size:0.79rem;font-weight:600;">${esc(r.id)}</td>
        <td>${esc(r.category)}</td>
        <td class="mono" style="font-weight:700;">+${esc(r.weight)}</td>
        <td style="color:var(--ink-secondary);">${esc(r.description)}</td>
      </tr>
    `).join("");
  }

  // History tab
  async function loadHistory() {
    let items = getLocalHistory();
    let stats = {
      total: items.length,
      safe: items.filter((i) => i.verdict === "SAFE").length,
      suspicious: items.filter((i) => i.verdict === "SUSPICIOUS").length,
      malicious: items.filter((i) => i.verdict === "MALICIOUS").length
    };
    if (apiOnline) {
      try {
        const r = await fetch("/api/history?limit=120");
        if (r.ok) {
          const data = await r.json();
          if (data.items && data.items.length) {
            items = data.items;
            stats = data.stats;
          }
        }
      } catch (_) {}
    }
    historyCache = items;

    document.getElementById("history-stats").innerHTML = `
      <div class="stat-card"><div class="stat-label">Total Scans</div><div class="stat-num">${stats.total}</div></div>
      <div class="stat-card"><div class="stat-label">Good URLs</div><div class="stat-num safe">${stats.safe}</div></div>
      <div class="stat-card"><div class="stat-label">Caution</div><div class="stat-num warn">${stats.suspicious}</div></div>
      <div class="stat-card"><div class="stat-label">Bad URLs</div><div class="stat-num danger">${stats.malicious}</div></div>
    `;
    renderHistoryRows();
  }

  function renderHistoryRows() {
    const tbody = document.getElementById("history-body");
    const filtered = currentHistoryFilter === "ALL"
      ? historyCache
      : historyCache.filter((i) => i.verdict === currentHistoryFilter);

    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty-state">No scans recorded yet for this filter.</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered.map((i) => `
      <tr>
        <td><span class="pill-verdict ${esc(i.verdict)}">${esc(i.label)}</span></td>
        <td class="mono" style="font-weight:700;">${esc(i.score)}</td>
        <td class="mono" style="font-size:0.78rem;">${esc(i.payload_type)}</td>
        <td class="mono" style="font-size:0.79rem;max-width:340px;word-break:break-all;">${esc(i.input)}</td>
        <td style="font-size:0.79rem;color:var(--ink-muted);">${esc(i.source || "web")}</td>
        <td style="font-size:0.79rem;color:var(--ink-muted);white-space:nowrap;">${esc(formatTime(i.checked_at))}</td>
      </tr>
    `).join("");
  }

  document.querySelectorAll("#history-filters .chip").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll("#history-filters .chip").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      currentHistoryFilter = btn.dataset.filter;
      renderHistoryRows();
    });
  });

  document.getElementById("export-history-btn").addEventListener("click", () => {
    const blob = new Blob([JSON.stringify(historyCache, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "qshield-scan-history.json";
    a.click();
    showToast("Exported JSON history");
  });

  document.getElementById("clear-history-btn").addEventListener("click", async () => {
    localStorage.removeItem(LOCAL_HISTORY_KEY);
    if (apiOnline) {
      await fetch("/api/history", { method: "DELETE" }).catch(() => {});
    }
    historyCache = [];
    loadHistory();
    showToast("Scan history cleared");
  });

  // Handle incoming Android Web Share Target / Bookmarklet query params (?url=... or ?text=...)
  async function handleIncomingShare() {
    const params = new URLSearchParams(window.location.search);
    const shared = params.get("url") || params.get("text");
    if (shared) {
      urlInput.value = shared;
      switchTab("scan");
      const res = await runScan(shared, "share_target", false);
      renderResult("scan-result-container", res);
      showToast("Scanned shared link");
    }
  }

  // Register Service Worker for offline PWA
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register("/sw.js").catch(() => {});
  }

  // Bootstrap
  initPhoneSetup();
  renderQrGallery();
  checkApiHealth().then(() => handleIncomingShare());
})();
