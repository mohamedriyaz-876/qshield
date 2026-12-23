/* QShield extension popup controller */
(function () {
  "use strict";

  const safeToastToggle = document.getElementById("safe-toast-toggle");
  const remoteApiToggle = document.getElementById("remote-api-toggle");
  const remoteApiUrl = document.getElementById("remote-api-url");

  chrome.storage.sync.get({ showSafeToast: false, useRemoteApi: false, remoteApiUrl: "" }, (cfg) => {
    safeToastToggle.checked = cfg.showSafeToast;
    remoteApiToggle.checked = cfg.useRemoteApi;
    remoteApiUrl.value = cfg.remoteApiUrl;
  });

  const save = () => chrome.storage.sync.set({
    showSafeToast: safeToastToggle.checked,
    useRemoteApi: remoteApiToggle.checked,
    remoteApiUrl: remoteApiUrl.value.trim()
  });

  safeToastToggle.addEventListener("change", save);
  remoteApiToggle.addEventListener("change", save);
  remoteApiUrl.addEventListener("blur", save);

  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const tab = tabs?.[0];
    if (!tab?.url || !/^https?:/i.test(tab.url)) {
      document.getElementById("verdict-badge").textContent = "Internal Page";
      document.getElementById("verdict-score").textContent = "—";
      document.getElementById("verdict-summary").textContent = "Open any http:// or https:// website to inspect it.";
      return;
    }

    const res = window.QShieldAnalyzer.analyzeUrl(tab.url);
    const card = document.getElementById("verdict-card");
    card.className = `verdict-card ${res.verdict}`;
    document.getElementById("verdict-badge").textContent = res.label;
    document.getElementById("verdict-score").textContent = `${res.score}/100`;
    document.getElementById("tab-host").textContent = res.host || tab.url;
    document.getElementById("verdict-summary").textContent = res.summary;

    const list = document.getElementById("signals-list");
    list.innerHTML = "";
    (res.signals || []).slice(0, 5).forEach((s) => {
      const div = document.createElement("div");
      div.className = "sig";
      const span = document.createElement("span");
      span.textContent = s.title;
      const w = document.createElement("strong");
      w.textContent = s.weight > 0 ? `+${s.weight}` : "OK";
      div.appendChild(span);
      div.appendChild(w);
      list.appendChild(div);
    });
  });
})();
