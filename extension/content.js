/* QShield content script: displays an unobtrusive warning banner on risky websites */
(function () {
  "use strict";
  if (window.top !== window.self) return;
  if (!window.QShieldAnalyzer) return;

  const BANNER_ID = "qshield-phish-banner-host";
  if (document.getElementById(BANNER_ID)) return;

  const url = window.location.href;
  const result = window.QShieldAnalyzer.analyzeUrl(url);

  chrome.storage.sync.get({ showSafeToast: false }, (cfg) => {
    if (result.verdict === "SAFE" && !cfg.showSafeToast) return;

    const palette =
      result.verdict === "MALICIOUS"
        ? { bg: "#991B1B", border: "#DC2626", tag: "BAD URL" }
        : result.verdict === "SUSPICIOUS"
          ? { bg: "#92400E", border: "#D97706", tag: "CAUTION" }
          : { bg: "#065F46", border: "#059669", tag: "GOOD URL" };

    const host = document.createElement("div");
    host.id = BANNER_ID;
    host.style.cssText = "position:fixed;top:0;left:0;right:0;z-index:2147483647;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;";
    const shadow = host.attachShadow({ mode: "closed" });

    const topReason = result.signals?.[0]?.title || result.summary;
    shadow.innerHTML = `
      <style>
        .bar {
          display:flex;align-items:center;justify-content:space-between;gap:12px;
          padding:10px 16px;background:${palette.bg};color:#FFFFFF;
          border-bottom:3px solid ${palette.border};
          box-shadow:0 6px 20px rgba(0,0,0,0.22);font-size:13px;line-height:1.35;
        }
        .left { display:flex;align-items:center;gap:10px;min-width:0; }
        .pill {
          background:rgba(255,255,255,0.2);padding:2px 8px;border-radius:6px;
          font-weight:700;font-size:11px;letter-spacing:0.04em;white-space:nowrap;
        }
        .text { overflow:hidden;text-overflow:ellipsis;white-space:nowrap; }
        .actions { display:flex;align-items:center;gap:8px;flex-shrink:0; }
        button {
          appearance:none;border:1px solid rgba(255,255,255,0.35);background:rgba(255,255,255,0.12);
          color:#FFFFFF;padding:4px 10px;border-radius:6px;font-size:12px;font-weight:600;cursor:pointer;
        }
        button:hover { background:rgba(255,255,255,0.24); }
        button.leave { background:#FFFFFF;color:${palette.bg};border-color:#FFFFFF; }
      </style>
      <div class="bar" role="alert">
        <div class="left">
          <span class="pill">QShield · ${palette.tag} (${result.score}/100)</span>
          <span class="text"></span>
        </div>
        <div class="actions">
          ${result.verdict === "MALICIOUS" ? '<button class="leave" id="qs-leave">Go Back</button>' : ""}
          <button id="qs-dismiss">Dismiss</button>
        </div>
      </div>
    `;
    shadow.querySelector(".text").textContent = topReason;
    shadow.getElementById("qs-dismiss").addEventListener("click", () => host.remove());
    const leaveBtn = shadow.getElementById("qs-leave");
    if (leaveBtn) leaveBtn.addEventListener("click", () => { history.length > 1 ? history.back() : window.close(); });

    document.documentElement.appendChild(host);
    if (result.verdict === "SAFE") setTimeout(() => host.remove(), 3500);
  });
})();
