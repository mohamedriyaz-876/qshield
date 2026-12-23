/* QShield MV3 background service worker: checks every tab navigation and updates badge */
importScripts("analyzer.js");

const BADGE_STYLE = {
  SAFE: { text: "OK", color: "#059669" },
  SUSPICIOUS: { text: "!", color: "#D97706" },
  MALICIOUS: { text: "BAD", color: "#DC2626" }
};

async function evaluateTab(tabId, rawUrl) {
  if (!rawUrl || !/^https?:/i.test(rawUrl)) {
    chrome.action.setBadgeText({ tabId, text: "" });
    return;
  }

  let result = self.QShieldAnalyzer.analyzeUrl(rawUrl);

  // Optional remote API enrichment if user configured one in popup settings
  try {
    const cfg = await chrome.storage.sync.get({ remoteApiUrl: "", useRemoteApi: false });
    if (cfg.useRemoteApi && cfg.remoteApiUrl) {
      const apiBase = cfg.remoteApiUrl.replace(/\/$/, "");
      const resp = await fetch(`${apiBase}/api/scan`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ input: rawUrl, source: "chrome_extension", deep_check: false })
      });
      if (resp.ok) result = await resp.json();
    }
  } catch (_) {}

  const style = BADGE_STYLE[result.verdict] || BADGE_STYLE.SAFE;
  chrome.action.setBadgeText({ tabId, text: style.text });
  chrome.action.setBadgeBackgroundColor({ tabId, color: style.color });
  chrome.action.setTitle({
    tabId,
    title: `QShield: ${result.label} (${result.score}/100)`
  });

  chrome.storage.session?.set({ [`tab_${tabId}`]: result }).catch(() => {});
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.url || (changeInfo.status === "complete" && tab.url)) {
    evaluateTab(tabId, changeInfo.url || tab.url);
  }
});

chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try {
    const tab = await chrome.tabs.get(tabId);
    if (tab?.url) evaluateTab(tabId, tab.url);
  } catch (_) {}
});

chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.session?.remove(`tab_${tabId}`).catch(() => {});
});
