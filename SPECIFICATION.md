# QShield — Technical Specification
## Remote QR Fake Detector (Quishing) & Real-Time Mobile Phishing Link Protection

**Version:** 1.0.0  
**Scope:** Remote Analysis API · Mobile-First PWA · Chromium MV3 Extension · Android Native Link Interceptor

---

## 1. Purpose & Threat Model

Users encounter malicious links primarily through two vectors on mobile devices:
1. **Quishing (QR Code Phishing):** Fake or physically tampered QR stickers placed over legitimate payment/parking/menu codes, malicious UPI collect requests (`upi://pay`), rogue Wi-Fi credentials, or APK download links.
2. **Mobile Web Phishing:** Links opened in **Chrome**, Samsung Internet, Edge, Safari, or in-app WebViews from SMS (smishing), WhatsApp, email, or search ads.

**Core Requirement:** Whenever a user scans a QR code or opens a link on their phone in Chrome or another browser, QShield classifies the target as **Good (`SAFE`)**, **Caution (`SUSPICIOUS`)**, or **Bad (`MALICIOUS`)** with an explainable 0–100 risk score and exact evidence signals—in under **25 ms locally** (offline heuristic engine) and under **1.5 s remotely** (deep network, redirect, DNS, and TLS inspection).

### Assets & Threats Mitigated
| Threat Class | Example Attack | Detection Layer |
| --- | --- | --- |
| Brand Typosquatting | `paypa1-secure.com`, `onlinesbi-kyc.xyz`, `ph0nepe-refund.top` | Lexical + Levenshtein distance |
| IDN / Punycode Homograph | `xn--pple-43d.com`, Cyrillic `аpple.com` (`U+0430`) | Mixed-script & Punycode detector |
| Subdomain Deception | `https://hdfcbank.com.verify-login.icu/otp` | Public suffix + brand-in-subdomain rule |
| Authority Confusion (`@`) | `https://google.com@evil.example/login` | RFC 3986 userinfo parser |
| IP / Obfuscated Host | `http://192.0.2.45/login`, `http://0xC000022D/` | IPv4/IPv6/hex/dword/octal normalizer |
| Open Redirect / Shorteners | `https://bit.ly/3xyz...` → phishing host | Safe remote redirect expander (max 6 hops) |
| Dangerous URI Schemes | `javascript:`, `data:text/html`, `intent://` | Scheme allowlist/blocklist |
| Fake UPI Payment QR | `upi://pay?pa=helpdesk-kyc@ybl&am=15000&pn=SBI%20Refund` | UPI parameter & VPA heuristic analyzer |
| Physical QR Sticker Overlay | Pasted rectangular sticker over genuine merchant standee | Computer-vision edge/border & quiet-zone check |
| Drive-by APK / Double Ext | `https://reward-claim.site/invoice.pdf.apk` | Dangerous extension detector |
| DGA Random Domains | `https://xq7m9zk2p1w8.xyz/auth` | Shannon entropy analyzer |

---

## 2. Classification & Weighted Scoring Matrix

Every analyzed input produces a deterministic **Risk Score** `S ∈ [0, 100]` computed from the capped sum of triggered signals:

$$S = \min\left(100,\; \sum_{i} w_i\right)$$

### Verdict Thresholds
| Score Range | Verdict | UI Label | Phone Action |
| --- | --- | --- | --- |
| `0 – 24` | `SAFE` | **Good URL** | Allow navigation; subtle green badge/status |
| `25 – 59` | `SUSPICIOUS` | **Caution** | Show warning banner before user enters credentials or pays |
| `60 – 100` | `MALICIOUS` | **Bad URL / Phish** | Block/warn prominently with full-width alert & Back-to-Safety action |

### Signal Rule Catalog & Weights

#### A. Critical Signals (`+30` to `+75`)
| Rule ID | Condition | Weight |
| --- | --- | --- |
| `DANGEROUS_SCHEME` | Scheme in `{javascript, data, vbscript, file, blob}` | `+75` |
| `AUTHORITY_CONFUSION` | URL contains `@` before the host component | `+55` |
| `KNOWN_BAD_PATTERN` | Matches known local blocklist / malware host | `+70` |
| `HOMOGRAPH_MIXED_SCRIPT` | Host mixes Latin with Cyrillic/Greek/Armenian confusables | `+50` |
| `TYPOSQUAT_BRAND` | Registrable domain within Levenshtein distance 1–2 of a protected brand | `+42` |
| `BRAND_IMPERSONATION_SUBDOMAIN` | Protected brand appears in subdomain/path of unrelated domain | `+38` |
| `RAW_IP_HOST` | Direct IPv4/IPv6/hex/octal/integer host instead of domain | `+38` |
| `DOUBLE_EXTENSION_EXEC` | Path ends with `.apk`, `.exe`, `.scr`, `.msi`, `.bat`, or `.pdf.apk` | `+38` |
| `UPI_SCAM_PATTERN` | UPI `tn`/`pn`/`pa` contains urgency/kyc/refund/lottery cues or invalid VPA | `+35` |
| `REDIRECT_TO_MALICIOUS` | Remote redirect chain terminates on higher-risk host | `+30` |

#### B. Elevated Signals (`+15` to `+29`)
| Rule ID | Condition | Weight |
| --- | --- | --- |
| `PUNYCODE_DOMAIN` | Host contains `xn--` ACE label | `+26` |
| `HIGH_RISK_TLD` | TLD in abused set (`.xyz`, `.top`, `.tk`, `.ml`, `.ga`, `.cf`, `.gq`, `.zip`, `.mov`, `.click`, `.icu`, `.buzz`, `.vip`, `.support`, `.cam`, `.rest`, `.shop`, `.site`, `.online`) | `+22` |
| `INSECURE_HTTP` | Uses plaintext `http://` (higher weight if login/payment keywords present) | `+15` (`+28` w/ sensitive path) |
| `MULTI_HOP_REDIRECT` | 3+ redirects observed during safe remote expansion | `+22` |
| `TLS_CERT_ERROR` | Expired, self-signed, or hostname-mismatched certificate | `+28` |
| `DNS_UNRESOLVED` | Domain fails A/AAAA lookup | `+18` |
| `SUSPICIOUS_KEYWORDS` | 2+ phishing/lure terms (`verify`, `login`, `kyc`, `otp`, `refund`, `suspended`, `urgent`, `wallet`, `reward`, `prize`, `unlock`) | `+16` to `+28` |
| `URL_SHORTENER` | Known shortener (`bit.ly`, `tinyurl.com`, `t.co`, `cutt.ly`, `is.gd`, `rb.gy`, `shorturl.at`) concealing destination | `+18` |
| `UPI_PREFILLED_HIGH_AMOUNT` | UPI QR pre-fills high transaction amount (`>= ₹5,000`) with personal/unverified VPA | `+20` |
| `WIFI_OPEN_NETWORK` | QR encodes unencrypted Wi-Fi (`T:nopass`) | `+24` |
| `NON_STANDARD_PORT` | Explicit port outside `{80, 443}` | `+20` |

#### C. Informational / Low Signals (`+6` to `+14`)
| Rule ID | Condition | Weight |
| --- | --- | --- |
| `HIGH_DOMAIN_ENTROPY` | Registrable label Shannon entropy `>= 3.6` (length `>= 10`) | `+14` |
| `EXCESSIVE_SUBDOMAINS` | 4+ host labels (e.g., `a.b.c.d.example.com`) | `+12` |
| `LONG_URL` | URL length `> 100` chars (`> 180` adds `+16`) | `+8` / `+16` |
| `PERCENT_OBFUSCATION` | Excess `%xx` encoding in host or path (`>= 5` encoded sequences) | `+12` |
| `EXCESSIVE_HYPHENS` | 3+ hyphens in domain name | `+12` |
| `DIGIT_SUBSTITUTION` | Leetspeak substitution inside domain (`0→o`, `1→l/i`, `3→e`, `5→s`) | `+10` |
| `QR_TAMPER_INDICATOR` | Visual sticker border / double finder / clipped quiet zone detected | `+18` to `+32` |

#### D. Trusted Baseline Deduction
- If the exact registrable domain matches a curated **high-trust allowlist** (e.g., `google.com`, `github.com`, `apple.com`, `microsoft.com`, `onlinesbi.sbi`, `hdfcbank.com`, `icicibank.com`, `npci.org.in`, `uidai.gov.in`) **AND** uses `https://` **AND** has no `@` authority confusion, no homograph script, and no dangerous extension, the score is clamped to `0–10` (`SAFE`) with an explicit `TRUSTED_DOMAIN` note.

---

## 3. Quishing (QR Code Fake Detector) Specification

### 3.1 Payload Classification
Decoded QR strings are classified before URL analysis:
1. **`URL`** (`http://`, `https://`, or bare domain) → Full URL phishing engine + remote redirect/TLS check.
2. **`UPI_PAYMENT`** (`upi://pay?...`) → Parses `pa` (VPA/payee address), `pn` (payee name), `am` (amount), `cu` (currency), `mc` (merchant category), `tn` (note). Flags:
   - Missing or malformed VPA (must match `^[a-zA-Z0-9._-]{2,}@[a-zA-Z0-9]{2,}$`).
   - Impersonation keywords in `pa`/`pn`/`tn` (`refund`, `cashback`, `kyc`, `prize`, `customer care`, `helpdesk`, `sbi`, `hdfc`, `phonepe`, `paytm`).
   - Missing merchant category code (`mc`) paired with pre-filled high amount (`am >= 5000`).
3. **`WIFI`** (`WIFI:T:...;S:...;P:...;;`) → Warns on `nopass` open networks, hidden SSIDs (`H:true`), and credential-captive SSID lures (`Free_Airport_WiFi`, `Public_5G`).
4. **`SMS` / `TEL` / `MAILTO`** → Warns on premium/short-code targets and social-engineering pre-filled bodies (OTP/KYC).
5. **`APP_INTENT` / `DATA` / `JS`** → Flagged critical (`MALICIOUS`).
6. **`TEXT`** → Scans embedded text for hidden URLs or OTP/UPI phishing lures.

### 3.2 Visual Tampering Inspection (Image Upload / Camera Capture)
The backend `qr_inspector.py` evaluates uploaded QR images using **Pillow (PIL)** for physical sticker tampering:
1. **Quiet-Zone Integrity:** Verifies a clean light margin surrounds the QR bounding box. Clipped/darkened margins indicate overlaid stickers or cropped fakes.
2. **Rectangular Border / Sticker Edge Score:** Samples gradient intensity along concentric outer rings to detect sharp rectangular sticker seams placed over a printed standee.
3. **Contrast & Binarization Quality:** Computes foreground/background luminance contrast ratio and flags degraded photocopies/re-photographed screens.
4. **Aspect Ratio / Geometry Skew:** Checks bounding box distortion and uneven quadrant density (indicating potential partial masking or double-printed QR overlays).

> **Note:** Visual tampering signals raise the caution score but never falsely claim certainty on clean screenshots; they are clearly labeled as image-quality/tamper indicators alongside payload analysis.

---

## 4. Remote REST API Specification

Base URL: `https://<your-qshield-host>/api` (local dev: `http://localhost:8080/api`)

### Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Service status, engine version, optional TI plugin status |
| `POST` | `/api/scan` | Analyze a URL or raw QR payload (local + optional deep network check) |
| `POST` | `/api/scan-batch` | Analyze up to 25 URLs in one request (for page link auditing) |
| `POST` | `/api/inspect-qr-image` | Multipart upload (`file`) for visual QR tamper & sticker analysis |
| `GET` | `/api/history` | Recent scan audit records (redacted query values optional) |
| `GET` | `/api/spec` | Machine-readable rules, weights, and verdict thresholds |

### `POST /api/scan` Request
```json
{
  "input": "https://bit.ly/3example",
  "source": "chrome_extension",
  "deep_check": true
}
```

### `POST /api/scan` Response
```json
{
  "input": "https://bit.ly/3example",
  "normalized_url": "https://bit.ly/3example",
  "payload_type": "URL",
  "score": 40,
  "verdict": "SUSPICIOUS",
  "label": "Caution",
  "summary": "Shortened URL hides its final destination; inspect carefully before opening.",
  "signals": [
    {
      "id": "URL_SHORTENER",
      "severity": "medium",
      "weight": 18,
      "title": "URL shortener detected",
      "detail": "Domain bit.ly masks the true destination URL."
    }
  ],
  "network": {
    "dns_resolved": true,
    "resolved_ips": ["67.199.248.11"],
    "redirects": [],
    "final_url": "https://bit.ly/3example",
    "tls": { "valid": true, "issuer": "DigiCert", "days_remaining": 140 }
  },
  "recommendations": ["Do not enter passwords or OTPs unless you trust the destination."],
  "scan_time_ms": 18.4,
  "checked_at": "2026-12-23T06:00:00Z"
}
```

### Security & Privacy Safeguards
- **SSRF Protection:** Remote redirect expansion & DNS inspection explicitly block private/loopback/link-local/multicast IP ranges (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `::1`, `fc00::/7`).
- **No JS Execution:** Redirect inspection uses strict HTTP `HEAD` (falling back to header-only `GET` with `allow_redirects=False` loop), 4-second timeout, max 6 hops.
- **Privacy (Optional K-Anonymity Production Upgrade):** In production deployments, clients may send only SHA-256 URL/domain hash prefixes (first 5 hex chars) when checking threat-intelligence feeds so raw browsing history never leaves the phone.
- **Optional External Threat Intel Hooks:** Server supports environment variables `GOOGLE_SAFE_BROWSING_KEY` and `VIRUSTOTAL_API_KEY` for optional third-party reputation enrichment without breaking offline standalone mode.

---

## 5. Mobile Browser Protection Specification (Chrome & Other Browsers)

Because mobile OS sandboxes restrict one app from silently modifying another app's tabs, QShield specifies **four layered integration tiers** so users can pick the protection level that matches their phone:

| Tier | Platform | How It Works | Setup Effort | Automatic on Chrome? |
| --- | --- | --- | --- | --- |
| **1. PWA + Share Target** | Android Chrome, iOS Safari | Install QShield to home screen. Tap **Share → QShield** from WhatsApp, SMS, Gmail, or Chrome to check any link before trusting it. Offline-capable via Service Worker. | 30 seconds | On-demand (1 tap) |
| **2. MV3 Browser Extension** | Chrome Desktop, Edge, Brave, Kiwi Browser (Android), Firefox Android | Listens to `webNavigation.onCommitted` / `tabs.onUpdated` on every page load. Updates badge (`OK` / `!` / `BAD`) and injects a top warning banner directly on suspicious/malicious pages. | 2 minutes | **Yes — 100% automatic** |
| **3. Bookmarklet** | Mobile Chrome & Safari | One bookmark named `Check with QShield` runs `javascript:...` on the active tab to display an instant overlay verdict without installing anything. | 30 seconds | On-demand (1 tap) |
| **4. Android Native Companion** | Android 8.0+ (works with Chrome, Edge, Samsung Internet, Firefox) | `LinkCheckActivity` registers as an HTTP/HTTPS `ACTION_VIEW` interceptor (scans tapped links *before* Chrome loads them). Optional `ChromeUrlAccessibilityService` reads Chrome's `url_bar` node and displays a floating Good/Caution/Bad notification pill on every navigation. | Android Studio build | **Yes — system-wide** |

### Optional Enterprise / Zero-App Tier: Encrypted DNS (DoH)
For system-wide blocking across **every app and browser** on both Android (Private DNS) and iOS (DNS Profile), pair QShield's threat list with a DNS-over-HTTPS resolver (e.g., Cloudflare Family/Security, Quad9, NextDNS, or a self-hosted AdGuard/Blocky instance syncing QShield's `/api/history` blocklist).

---

## 6. Performance Targets & Test Acceptance Criteria

| Metric | Target |
| --- | --- |
| Client-side heuristic scan latency | `< 10 ms` (p95) |
| Remote API scan latency (without deep check) | `< 30 ms` (p95) |
| Remote API scan latency (with DNS/TLS/redirect) | `< 2000 ms` (p95) |
| Known phishing sample detection rate (test suite) | `100%` flagged `SUSPICIOUS` or `MALICIOUS` |
| Known benign brand detection rate (test suite) | `100%` classified `SAFE` (`score < 25`) |
| SSRF internal IP block rate | `100%` blocked before socket connect |
