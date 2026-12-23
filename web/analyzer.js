/**
 * QShield client-side phishing URL & QR payload analyzer (v1.0.0).
 * Zero dependencies — runs offline in mobile PWA, Service Worker, and Chrome MV3 extension.
 */
(function (globalScope) {
  "use strict";

  const MULTI_PART_TLDS = new Set([
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in", "nic.in", "res.in",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk",
    "com.au", "net.au", "org.au", "gov.au", "edu.au",
    "co.jp", "ne.jp", "or.jp", "go.jp",
    "com.br", "com.mx", "com.sg", "com.hk", "co.nz", "co.za"
  ]);

  const HIGH_RISK_TLDS = new Set([
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "click", "icu",
    "buzz", "vip", "support", "cam", "rest", "shop", "site", "online", "live",
    "club", "work", "loan", "win", "bid", "info", "cyou", "cfd", "sbs",
    "monster", "quest", "bond", "beauty", "hair"
  ]);

  const URL_SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "rb.gy", "shorturl.at",
    "rebrand.ly", "ow.ly", "buff.ly", "goo.gl", "tiny.cc", "bl.ink", "lnkd.in",
    "qr.ae", "u.to", "v.gd", "x.co", "bitly.com", "s.id", "t.ly"
  ]);

  const DANGEROUS_SCHEMES = new Set(["javascript", "data", "vbscript", "file", "blob", "intent"]);

  const DANGEROUS_EXTENSIONS = [
    ".apk", ".exe", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".jar",
    ".dmg", ".pkg", ".sh", ".pif", ".hta", ".iso"
  ];

  const SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "log-in", "verify", "verification", "update",
    "secure", "security", "account", "suspend", "suspended", "urgent", "kyc",
    "otp", "refund", "cashback", "reward", "prize", "lottery", "winner",
    "unlock", "wallet", "password", "passcode", "billing", "invoice", "bank",
    "claim", "gift", "bonus", "helpdesk", "customer-care", "reactivate", "confirm",
    "pan-card", "aadhaar", "epfo", "challan", "electricity-bill", "disconnect"
  ];

  const UPI_SCAM_KEYWORDS = [
    "refund", "cashback", "reward", "prize", "lottery", "kyc", "otp", "winner",
    "bonus", "claim", "helpdesk", "customer care", "customercare", "support",
    "verify", "reversal", "olx", "army", "urgent", "penalty", "challan",
    "electricity", "disconnect", "blocked", "unblock", "receive"
  ];

  const PROTECTED_BRANDS = {
    google: ["google.com", "google.co.in", "goo.gl", "googleapis.com", "gmail.com", "youtube.com"],
    paypal: ["paypal.com", "paypal.me"],
    apple: ["apple.com", "icloud.com"],
    microsoft: ["microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"],
    amazon: ["amazon.com", "amazon.in", "amzn.to", "aws.amazon.com"],
    netflix: ["netflix.com"],
    whatsapp: ["whatsapp.com", "wa.me"],
    instagram: ["instagram.com"],
    facebook: ["facebook.com", "fb.com", "meta.com"],
    linkedin: ["linkedin.com"],
    github: ["github.com", "githubusercontent.com"],
    cloudflare: ["cloudflare.com"],
    dropbox: ["dropbox.com"],
    onlinesbi: ["onlinesbi.sbi", "sbi.co.in", "bank.sbi"],
    sbi: ["onlinesbi.sbi", "sbi.co.in", "bank.sbi", "sbicard.com"],
    hdfcbank: ["hdfcbank.com"],
    icicibank: ["icicibank.com"],
    axisbank: ["axisbank.com"],
    kotak: ["kotak.com"],
    phonepe: ["phonepe.com"],
    paytm: ["paytm.com", "paytmbank.com"],
    gpay: ["pay.google.com", "google.com"],
    npci: ["npci.org.in", "bhimupi.org.in"],
    uidai: ["uidai.gov.in", "myaadhaar.uidai.gov.in"],
    irctc: ["irctc.co.in"],
    indiapost: ["indiapost.gov.in"],
    incometax: ["incometax.gov.in"]
  };

  const TRUSTED_DOMAINS = new Set([
    "google.com", "google.co.in", "youtube.com", "wikipedia.org", "github.com",
    "apple.com", "icloud.com", "microsoft.com", "office.com", "outlook.com",
    "amazon.com", "amazon.in", "netflix.com", "paypal.com", "whatsapp.com",
    "instagram.com", "facebook.com", "linkedin.com", "cloudflare.com", "mozilla.org",
    "onlinesbi.sbi", "sbi.co.in", "hdfcbank.com", "icicibank.com", "axisbank.com",
    "kotak.com", "phonepe.com", "paytm.com", "npci.org.in", "uidai.gov.in",
    "irctc.co.in", "indiapost.gov.in", "incometax.gov.in", "gov.in", "nic.in",
    "anthropic.com", "openai.com", "stackoverflow.com", "python.org"
  ]);

  const KNOWN_BAD_DOMAINS = new Set([
    "evil-phish.example", "malware.testing.google.test", "fake-sbi-kyc.xyz",
    "paypa1-verify-account.top", "qr-scam-demo.icu"
  ]);

  const LEET_MAP = { "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b" };

  function deLeet(str) {
    return str.replace(/[0134578]/g, (c) => LEET_MAP[c] || c);
  }

  function shannonEntropy(text) {
    if (!text) return 0;
    const freq = {};
    for (const ch of text) freq[ch] = (freq[ch] || 0) + 1;
    let ent = 0;
    for (const k in freq) {
      const p = freq[k] / text.length;
      ent -= p * Math.log2(p);
    }
    return ent;
  }

  function levenshtein(a, b) {
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;
    let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
    for (let i = 1; i <= a.length; i++) {
      const curr = [i];
      for (let j = 1; j <= b.length; j++) {
        const cost = a[i - 1] === b[j - 1] ? 0 : 1;
        curr.push(Math.min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost));
      }
      prev = curr;
    }
    return prev[b.length];
  }

  function extractRegistrableDomain(host) {
    const h = (host || "").trim().toLowerCase().replace(/\.$/, "");
    if (!h) return "";
    const parts = h.split(".");
    if (parts.length <= 2) return h;
    const lastTwo = parts.slice(-2).join(".");
    if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
      return parts.slice(-3).join(".");
    }
    return lastTwo;
  }

  function detectIpHost(host) {
    const clean = host.replace(/^\[|\]$/g, "");
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(clean)) return { isIp: true, reason: "Direct IPv4 address" };
    if (clean.includes(":") && /^[0-9a-fA-F:]+$/.test(clean)) return { isIp: true, reason: "Direct IPv6 address" };
    if (/^0x[0-9a-fA-F]+$/.test(clean)) return { isIp: true, reason: "Hex-encoded IP address" };
    if (/^\d{8,10}$/.test(clean)) return { isIp: true, reason: "Decimal integer IP address" };
    const parts = clean.split(".");
    if (parts.length === 4 && parts.every((p) => /^(0x[0-9a-fA-F]+|\d+)$/.test(p))) {
      return { isIp: true, reason: "Obfuscated IPv4 address" };
    }
    return { isIp: false, reason: "" };
  }

  function detectMixedScripts(host) {
    const scripts = new Set();
    for (const ch of host) {
      const cp = ch.codePointAt(0);
      if ((cp >= 0x0041 && cp <= 0x005a) || (cp >= 0x0061 && cp <= 0x007a)) scripts.add("Latin");
      else if (cp >= 0x0400 && cp <= 0x04ff) scripts.add("Cyrillic");
      else if (cp >= 0x0370 && cp <= 0x03ff) scripts.add("Greek");
      else if (cp >= 0x0530 && cp <= 0x058f) scripts.add("Armenian");
      else if (cp >= 0x0590 && cp <= 0x05ff) scripts.add("Hebrew");
      else if (cp >= 0x0600 && cp <= 0x06ff) scripts.add("Arabic");
    }
    return Array.from(scripts).sort();
  }

  function verdictFromScore(score) {
    if (score >= 60) return { verdict: "MALICIOUS", label: "Bad URL" };
    if (score >= 25) return { verdict: "SUSPICIOUS", label: "Caution" };
    return { verdict: "SAFE", label: "Good URL" };
  }

  function recommendationsFor(verdict, payloadType, signals) {
    const ids = new Set(signals.map((s) => s.id));
    if (verdict === "MALICIOUS") {
      const out = ["Do NOT open this link, enter passwords/OTPs, or approve any payment."];
      if (payloadType === "UPI_PAYMENT") {
        out.push("You NEVER need to scan a QR code or enter your UPI PIN to receive money.");
      } else {
        out.push("Navigate directly by typing the official website or opening the official app.");
      }
      return out;
    }
    if (verdict === "SUSPICIOUS") {
      const out = ["Verify the sender and exact domain spelling before proceeding."];
      if (ids.has("URL_SHORTENER")) out.push("Use Remote Deep Check to expand the shortened URL first.");
      if (ids.has("INSECURE_HTTP")) out.push("Avoid entering credentials or card numbers over unencrypted http://.");
      if (ids.has("WIFI_OPEN_NETWORK")) out.push("Avoid banking or sensitive logins on open, unencrypted Wi-Fi.");
      return out;
    }
    return ["No phishing indicators found. Still verify the HTTPS padlock before entering sensitive data."];
  }

  function analyzeUpi(raw, t0) {
    const signals = [];
    const qIdx = raw.indexOf("?");
    const params = new URLSearchParams(qIdx >= 0 ? raw.slice(qIdx + 1) : "");
    const pa = (params.get("pa") || "").trim();
    const pn = (params.get("pn") || "").trim();
    const am = (params.get("am") || "").trim();
    const mc = (params.get("mc") || "").trim();
    const tn = (params.get("tn") || "").trim();
    const cu = (params.get("cu") || "INR").trim();

    if (!pa || !/^[a-zA-Z0-9._-]{2,}@[a-zA-Z0-9.-]{2,}$/.test(pa)) {
      signals.push({
        id: "UPI_SCAM_PATTERN", severity: "critical", weight: 45,
        title: "Malformed or missing UPI ID (VPA)",
        detail: `Payee address '${pa || "(empty)"}' is not a valid UPI VPA.`
      });
    }
    const combined = `${pa} ${pn} ${tn}`.toLowerCase();
    const matched = UPI_SCAM_KEYWORDS.filter((kw) => combined.includes(kw));
    if (matched.length > 0) {
      signals.push({
        id: "UPI_SCAM_PATTERN", severity: "critical",
        weight: 35 + Math.min(20, (matched.length - 1) * 8),
        title: "UPI social-engineering lure detected",
        detail: `Payee/note mentions high-risk terms: ${[...new Set(matched)].slice(0, 5).join(", ")}.`
      });
    }
    if (am) {
      const amountVal = Number(am);
      if (!Number.isFinite(amountVal)) {
        signals.push({
          id: "UPI_SCAM_PATTERN", severity: "high", weight: 25,
          title: "Invalid UPI amount field",
          detail: `Amount '${am}' could not be parsed.`
        });
      } else if (amountVal >= 5000 && !mc) {
        signals.push({
          id: "UPI_PREFILLED_HIGH_AMOUNT", severity: "medium", weight: 26,
          title: "High pre-filled payment without merchant code",
          detail: `QR forces ${cu} ${amountVal.toLocaleString()} with no verified merchant category code (mc).`
        });
      } else if (amountVal >= 500 && /(refund|cashback|receive)/.test(combined)) {
        signals.push({
          id: "UPI_SCAM_PATTERN", severity: "critical", weight: 30,
          title: "Fake refund/receive QR trap",
          detail: `Refund/cashback QR asks you to PAY ${cu} ${amountVal.toLocaleString()}. Receiving money never uses a payment QR.`
        });
      }
    }

    const score = Math.min(100, signals.reduce((a, b) => a + b.weight, 0));
    const { verdict } = verdictFromScore(score);
    const label = verdict === "MALICIOUS" ? "Fake / Scam QR" : verdict === "SUSPICIOUS" ? "Caution QR" : "Valid UPI QR";
    return {
      input: raw, normalized_url: raw, payload_type: "UPI_PAYMENT",
      parsed_details: { pa, pn, am, cu, mc, tn },
      score, verdict, label,
      summary: verdict === "MALICIOUS"
        ? "High-risk UPI payment QR detected with scam/impersonation indicators."
        : verdict === "SUSPICIOUS"
          ? "UPI QR contains caution flags. Confirm recipient name and amount before paying."
          : "UPI QR format looks valid. Always verify the merchant name in your UPI app.",
      signals,
      recommendations: recommendationsFor(verdict, "UPI_PAYMENT", signals),
      scan_time_ms: Number((performance.now() - t0).toFixed(2)),
      checked_at: new Date().toISOString()
    };
  }

  function analyzeWifi(raw, t0) {
    const signals = [];
    const fields = {};
    const body = raw.toUpperCase().startsWith("WIFI:") ? raw.slice(5) : raw;
    for (const part of body.split(";")) {
      const idx = part.indexOf(":");
      if (idx > 0) fields[part.slice(0, idx).toUpperCase()] = part.slice(idx + 1);
    }
    const auth = (fields.T || "").toLowerCase();
    const ssid = fields.S || "";
    const hidden = (fields.H || "").toLowerCase() === "true";

    if (!auth || auth === "nopass" || auth === "none") {
      signals.push({
        id: "WIFI_OPEN_NETWORK", severity: "medium", weight: 28,
        title: "Open unencrypted Wi-Fi QR",
        detail: `Network '${ssid || "Unknown"}' uses no encryption — traffic can be intercepted.`
      });
    } else if (auth === "wep") {
      signals.push({
        id: "WIFI_WEAK_SECURITY", severity: "medium", weight: 20,
        title: "Weak WEP Wi-Fi encryption",
        detail: "WEP encryption is broken and unsafe for sensitive browsing."
      });
    }
    if (hidden) {
      signals.push({ id: "WIFI_HIDDEN_SSID", severity: "low", weight: 12, title: "Hidden Wi-Fi SSID", detail: "Hidden networks can stealthily connect devices." });
    }
    if (/free|airport|starbucks|public|govt|5g_free|guest/i.test(ssid)) {
      signals.push({ id: "WIFI_LURE_SSID", severity: "medium", weight: 15, title: "Lure-style public Wi-Fi name", detail: `SSID '${ssid}' resembles common rogue hotspot names.` });
    }
    const score = Math.min(100, signals.reduce((a, b) => a + b.weight, 0));
    const { verdict } = verdictFromScore(score);
    return {
      input: raw, normalized_url: raw, payload_type: "WIFI",
      parsed_details: { ssid, auth: auth || "nopass", hidden },
      score, verdict,
      label: verdict === "MALICIOUS" ? "Unsafe Wi-Fi QR" : verdict === "SUSPICIOUS" ? "Caution Wi-Fi" : "Safe Wi-Fi QR",
      summary: verdict === "SAFE" ? "Standard encrypted Wi-Fi QR configuration." : "QR configures an unencrypted or suspicious Wi-Fi network.",
      signals,
      recommendations: recommendationsFor(verdict, "WIFI", signals),
      scan_time_ms: Number((performance.now() - t0).toFixed(2)),
      checked_at: new Date().toISOString()
    };
  }

  function analyzeUrl(rawInput) {
    const t0 = performance.now();
    const raw = (rawInput || "").trim();
    if (!raw) {
      return {
        input: "", normalized_url: "", payload_type: "EMPTY", score: 0,
        verdict: "SAFE", label: "No Input", summary: "Enter a URL or scan a QR code.",
        signals: [], recommendations: [], scan_time_ms: 0, checked_at: new Date().toISOString()
      };
    }
    const lower = raw.toLowerCase();

    if (lower.startsWith("upi://")) return analyzeUpi(raw, t0);
    if (lower.startsWith("wifi:")) return analyzeWifi(raw, t0);

    const schemeMatch = raw.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
    if (schemeMatch && DANGEROUS_SCHEMES.has(schemeMatch[1].toLowerCase())) {
      const scheme = schemeMatch[1].toLowerCase();
      const signals = [{
        id: "DANGEROUS_SCHEME", severity: "critical", weight: 75,
        title: `Dangerous URI scheme (${scheme}:)`,
        detail: `The '${scheme}:' scheme can execute scripts, spoof pages, or launch unwanted app actions.`
      }];
      return {
        input: raw, normalized_url: raw, payload_type: "DANGEROUS_URI",
        score: 75, verdict: "MALICIOUS", label: "Bad URL",
        summary: `Dangerous ${scheme}: URI scheme blocked.`,
        signals, recommendations: recommendationsFor("MALICIOUS", "DANGEROUS_URI", signals),
        scan_time_ms: Number((performance.now() - t0).toFixed(2)),
        checked_at: new Date().toISOString()
      };
    }

    if (/^(smsto:|sms:|tel:|mailto:)/i.test(raw)) {
      const signals = [];
      const ptype = schemeMatch ? schemeMatch[1].toUpperCase() : "CONTACT";
      if (/(otp|kyc|verify|bank|urgent|blocked|lottery|prize)/.test(lower)) {
        signals.push({
          id: "SUSPICIOUS_KEYWORDS", severity: "high", weight: 45,
          title: "Suspicious pre-filled message lure",
          detail: "QR opens a call/SMS/email containing high-risk keywords (OTP/KYC/prize)."
        });
      } else {
        signals.push({ id: "CONTACT_ACTION_QR", severity: "low", weight: 12, title: `Direct ${ptype} action`, detail: "Verify recipient details before sending." });
      }
      const score = Math.min(100, signals.reduce((a, b) => a + b.weight, 0));
      const { verdict, label } = verdictFromScore(score);
      return {
        input: raw, normalized_url: raw, payload_type: ptype,
        score, verdict, label,
        summary: verdict === "SAFE" ? "Standard contact action QR." : "Suspicious pre-filled contact lure.",
        signals, recommendations: recommendationsFor(verdict, ptype, signals),
        scan_time_ms: Number((performance.now() - t0).toFixed(2)),
        checked_at: new Date().toISOString()
      };
    }

    let urlCandidate = raw;
    if (!raw.includes("://")) {
      const emb = raw.match(/(https?:\/\/\S+)/i);
      if (emb) urlCandidate = emb[1];
      else if (/^[a-zA-Z0-9\u00a0-\uffff._-]+(\.[a-zA-Z0-9\u00a0-\uffff-]+)+(:\d+)?([/?#].*)?$/.test(raw) || (raw.includes("@") && raw.includes("."))) {
        urlCandidate = /^(127\.|10\.|192\.168\.)/.test(raw) ? `http://${raw}` : `https://${raw}`;
      } else {
        const hits = SUSPICIOUS_KEYWORDS.filter((kw) => lower.includes(kw));
        const signals = hits.length >= 2 ? [{
          id: "SUSPICIOUS_KEYWORDS", severity: "medium", weight: 28,
          title: "Phishing language in QR text",
          detail: `Text contains lure terms: ${hits.slice(0, 5).join(", ")}.`
        }] : [];
        const score = signals.reduce((a, b) => a + b.weight, 0);
        const { verdict } = verdictFromScore(score);
        return {
          input: raw, normalized_url: raw, payload_type: "TEXT",
          score, verdict, label: verdict === "SAFE" ? "Safe Text" : "Caution Text",
          summary: verdict === "SAFE" ? "Plain text payload without URLs." : "Suspicious lure text detected.",
          signals, recommendations: recommendationsFor(verdict, "TEXT", signals),
          scan_time_ms: Number((performance.now() - t0).toFixed(2)),
          checked_at: new Date().toISOString()
        };
      }
    }

    // Parse raw host preserving Unicode and @ authority for accurate inspection
    const authorityMatch = urlCandidate.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/([^/?#]*)([^?#]*)(\?[^#]*)?/);
    let scheme = "https";
    let netlocRaw = "";
    let rawPath = "";
    let rawQuery = "";
    if (authorityMatch) {
      scheme = authorityMatch[1].toLowerCase();
      netlocRaw = authorityMatch[2];
      rawPath = authorityMatch[3] || "";
      rawQuery = authorityMatch[4] || "";
    }

    const hasAt = netlocRaw.includes("@");
    const hostPort = hasAt ? netlocRaw.split("@").pop() : netlocRaw;
    let host = hostPort;
    let port = null;
    if (hostPort.startsWith("[") && hostPort.includes("]")) {
      const idx = hostPort.indexOf("]");
      host = hostPort.slice(0, idx + 1);
      const rest = hostPort.slice(idx + 1);
      if (rest.startsWith(":") && /^\d+$/.test(rest.slice(1))) port = Number(rest.slice(1));
    } else if (hostPort.includes(":")) {
      const lastColon = hostPort.lastIndexOf(":");
      const pPart = hostPort.slice(lastColon + 1);
      if (/^\d+$/.test(pPart)) {
        host = hostPort.slice(0, lastColon);
        port = Number(pPart);
      }
    }

    const hostLower = host.toLowerCase().replace(/\.$/, "");
    let decodedPath = rawPath;
    let decodedQuery = rawQuery;
    try { decodedPath = decodeURIComponent(rawPath); } catch (_) {}
    try { decodedQuery = decodeURIComponent(rawQuery); } catch (_) {}
    const fullLower = `${hostLower}${decodedPath}${decodedQuery}`.toLowerCase();
    const regDomain = extractRegistrableDomain(hostLower);
    const tld = regDomain.includes(".") ? regDomain.split(".").pop() : "";
    const labels = hostLower.split(".");
    const regLabel = regDomain.split(".")[0] || "";
    const regLabelClean = deLeet(regLabel);

    const signals = [];
    let criticalTamper = false;

    if (KNOWN_BAD_DOMAINS.has(regDomain) || KNOWN_BAD_DOMAINS.has(hostLower)) {
      criticalTamper = true;
      signals.push({ id: "KNOWN_BAD_DOMAIN", severity: "critical", weight: 70, title: "Known malicious domain", detail: `${hostLower} matches the local threat blocklist.` });
    }

    if (hasAt) {
      criticalTamper = true;
      const prefix = netlocRaw.split("@")[0];
      signals.push({
        id: "AUTHORITY_CONFUSION", severity: "critical", weight: 55,
        title: "Authority confusion (@ symbol trap)",
        detail: `Browser ignores '${prefix}@' and actually connects to '${hostLower}'.`
      });
    }

    const scripts = detectMixedScripts(hostLower);
    if (scripts.length > 1 || scripts.some((s) => s === "Cyrillic" || s === "Greek" || s === "Armenian")) {
      criticalTamper = true;
      signals.push({
        id: "HOMOGRAPH_MIXED_SCRIPT", severity: "critical", weight: 50,
        title: "IDN homograph attack suspected",
        detail: `Domain mixes ${scripts.join(", ")} characters to visually spoof a legitimate brand.`
      });
    }

    if (hostLower.includes("xn--")) {
      criticalTamper = true;
      signals.push({
        id: "PUNYCODE_DOMAIN", severity: "high", weight: 26,
        title: "Punycode / internationalized domain",
        detail: `Encoded ACE label 'xn--' in '${hostLower}' is commonly used for lookalike domains.`
      });
    }

    const ipCheck = detectIpHost(hostLower);
    if (ipCheck.isIp) {
      criticalTamper = true;
      signals.push({
        id: "RAW_IP_HOST", severity: "critical", weight: 38,
        title: ipCheck.reason,
        detail: `Site uses raw address '${hostLower}' instead of a verifiable domain name.`
      });
    }

    const pathLower = decodedPath.toLowerCase();
    if (DANGEROUS_EXTENSIONS.some((ext) => pathLower.endsWith(ext))) {
      criticalTamper = true;
      const isDouble = /\.(pdf|doc|docx|jpg|png|txt|xlsx)\.(apk|exe|scr|msi|bat|cmd|js)$/.test(pathLower);
      signals.push({
        id: "DOUBLE_EXTENSION_EXEC", severity: "critical", weight: isDouble ? 48 : 38,
        title: isDouble ? "Double-extension malware lure" : "Direct executable/APK download",
        detail: `Path '${decodedPath}' serves a high-risk installable or executable file.`
      });
    }

    let isOfficial = false;
    for (const brand of Object.keys(PROTECTED_BRANDS)) {
      const offs = PROTECTED_BRANDS[brand];
      if (offs.some((d) => regDomain === d || hostLower === d || hostLower.endsWith(`.${d}`))) {
        isOfficial = true;
        break;
      }
    }

    if (!isOfficial && !ipCheck.isIp) {
      let subFound = false;
      let typoFound = false;
      const subText = labels.length > 2 ? labels.slice(0, -2).join(".") : "";

      for (const brand of Object.keys(PROTECTED_BRANDS)) {
        const offs = PROTECTED_BRANDS[brand];
        if (brand.length >= 4 && !subFound) {
          const boundaryHit = new RegExp(`(^|[^a-z])${brand}([^a-z]|$)`).test(`${subText}.${regLabel}`);
          const leetHit = regLabelClean.includes(brand) && /\d/.test(regLabel);
          if (boundaryHit || leetHit) {
            subFound = true;
            criticalTamper = true;
            signals.push({
              id: "BRAND_IMPERSONATION_SUBDOMAIN", severity: "critical", weight: 38,
              title: `Possible ${brand.toUpperCase()} impersonation`,
              detail: `'${brand}' appears in '${hostLower}', which is NOT an official ${brand} domain (${offs.slice(0, 2).join(", ")}).`
            });
            continue;
          }
        }
        if (brand.length >= 5 && !typoFound && !subFound) {
          const cands = [regLabel, regLabelClean, ...regLabel.split("-").filter((c) => c.length >= 4)];
          for (const cand of cands) {
            const dist = levenshtein(cand, brand);
            if (dist >= 1 && dist <= (brand.length >= 7 ? 2 : 1)) {
              typoFound = true;
              criticalTamper = true;
              signals.push({
                id: "TYPOSQUAT_BRAND", severity: "critical", weight: 42,
                title: `Lookalike / typosquat of ${brand.toUpperCase()}`,
                detail: `Domain label '${cand}' is only ${dist} edit(s) away from '${brand}'.`
              });
              break;
            }
          }
        }
      }
    }

    if (HIGH_RISK_TLDS.has(tld) && !isOfficial) {
      signals.push({
        id: "HIGH_RISK_TLD", severity: "medium", weight: 22,
        title: `High-risk TLD (.${tld})`,
        detail: `Top-level domain '.${tld}' is frequently abused in phishing and fake QR campaigns.`
      });
    }

    if (URL_SHORTENERS.has(regDomain) || URL_SHORTENERS.has(hostLower)) {
      signals.push({
        id: "URL_SHORTENER", severity: "medium", weight: 18,
        title: "URL shortener hides destination",
        detail: `Shortener '${hostLower}' conceals the true website; expand before opening.`
      });
    }

    const sensitiveHit = /(login|signin|bank|pay|kyc|otp|password|account|verify|upi|wallet)/.test(fullLower);
    if (scheme === "http") {
      signals.push({
        id: "INSECURE_HTTP", severity: sensitiveHit ? "high" : "medium",
        weight: sensitiveHit ? 28 : 15,
        title: "Unencrypted HTTP connection" + (sensitiveHit ? " on sensitive page" : ""),
        detail: "Traffic over http:// is unencrypted and lacks TLS identity verification."
      });
    }

    if (port !== null && port !== 80 && port !== 443) {
      signals.push({
        id: "NON_STANDARD_PORT", severity: "medium", weight: 20,
        title: `Non-standard port (:${port})`,
        detail: `Legitimate public websites rarely use port ${port}.`
      });
    }

    if (!isOfficial) {
      const kwHits = [...new Set(SUSPICIOUS_KEYWORDS.filter((kw) => fullLower.includes(kw)))];
      if (kwHits.length >= 2) {
        const w = Math.min(28, 12 + kwHits.length * 4);
        signals.push({
          id: "SUSPICIOUS_KEYWORDS", severity: w >= 24 ? "high" : "medium", weight: w,
          title: `${kwHits.length} phishing lure keywords found`,
          detail: `Matched terms: ${kwHits.slice(0, 6).join(", ")}.`
        });
      } else if (kwHits.length === 1 && HIGH_RISK_TLDS.has(tld)) {
        signals.push({
          id: "SUSPICIOUS_KEYWORDS", severity: "low", weight: 10,
          title: "Suspicious keyword on risky TLD",
          detail: `Term '${kwHits[0]}' paired with '.${tld}'.`
        });
      }
    }

    if (!ipCheck.isIp && labels.length >= 4 && !isOfficial) {
      signals.push({
        id: "EXCESSIVE_SUBDOMAINS", severity: "low", weight: 12,
        title: `Excessive subdomains (${labels.length} labels)`,
        detail: `Nested hostname '${hostLower}' can hide the real domain on narrow phone screens.`
      });
    }

    const hyphens = (hostLower.match(/-/g) || []).length;
    if (hyphens >= 3 && !isOfficial) {
      signals.push({ id: "EXCESSIVE_HYPHENS", severity: "low", weight: 12, title: `Excessive hyphens (${hyphens})`, detail: "Phishing domains frequently chain words with multiple hyphens." });
    }

    if (!isOfficial && !ipCheck.isIp && /([a-z][0135][a-z]|[0135][a-z]{2,})/.test(regLabel)) {
      signals.push({ id: "DIGIT_SUBSTITUTION", severity: "low", weight: 10, title: "Digit-for-letter substitution", detail: `Label '${regLabel}' mixes digits inside letters (leetspeak spoofing).` });
    }

    if (urlCandidate.length > 180) {
      signals.push({ id: "LONG_URL", severity: "medium", weight: 16, title: `Very long URL (${urlCandidate.length} chars)`, detail: "Long URLs obscure malicious parameters on mobile browsers." });
    } else if (urlCandidate.length > 100) {
      signals.push({ id: "LONG_URL", severity: "low", weight: 8, title: `Long URL (${urlCandidate.length} chars)`, detail: "Length exceeds typical clean links." });
    }

    const pctCount = (urlCandidate.match(/%[0-9a-fA-F]{2}/g) || []).length;
    if (pctCount >= 5) {
      signals.push({ id: "PERCENT_OBFUSCATION", severity: "low", weight: 12, title: `Heavy URL encoding (${pctCount} tokens)`, detail: "Repeated %XX sequences can obscure malicious paths." });
    }

    if (!ipCheck.isIp && !isOfficial && regLabel.length >= 10) {
      const ent = shannonEntropy(regLabel);
      if (ent >= 3.6) {
        signals.push({ id: "HIGH_DOMAIN_ENTROPY", severity: "low", weight: 14, title: `High domain randomness (entropy ${ent.toFixed(2)})`, detail: `'${regLabel}' resembles a randomly generated disposable domain.` });
      }
    }

    const isTrusted = (TRUSTED_DOMAINS.has(regDomain) || regDomain.endsWith(".gov.in") || regDomain.endsWith(".nic.in")) && scheme === "https" && !criticalTamper;
    const rawScore = signals.reduce((a, b) => a + b.weight, 0);
    let score = rawScore;
    if (isTrusted) {
      score = Math.min(10, Math.max(0, rawScore));
      signals.unshift({ id: "TRUSTED_DOMAIN", severity: "info", weight: 0, title: "Verified trusted domain", detail: `'${regDomain}' matches QShield's curated allowlist over HTTPS.` });
    } else {
      score = Math.min(100, rawScore);
    }

    signals.sort((a, b) => b.weight - a.weight);
    const { verdict, label } = verdictFromScore(score);
    const summary = verdict === "MALICIOUS"
      ? `Likely phishing or malicious link: ${signals[0]?.title || "multiple indicators"}.`
      : verdict === "SUSPICIOUS"
        ? `Proceed with caution: ${signals[0]?.title || "risk signals present"}.`
        : "Looks safe — no phishing, homograph, or impersonation indicators found.";

    return {
      input: raw, normalized_url: urlCandidate, payload_type: "URL",
      host: hostLower, registrable_domain: regDomain, scheme,
      score, verdict, label, summary, signals,
      recommendations: recommendationsFor(verdict, "URL", signals),
      scan_time_ms: Number((performance.now() - t0).toFixed(2)),
      checked_at: new Date().toISOString()
    };
  }

  globalScope.QShieldAnalyzer = {
    version: "1.0.0",
    analyzeUrl,
    extractRegistrableDomain
  };
})(typeof self !== "undefined" ? self : this);
