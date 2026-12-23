# QShield — Remote QR Fake Detector & Mobile Phishing Link Guard

**QShield** is a full-stack remote cybersecurity project that detects **fake/tampered QR codes (quishing)**, **UPI payment scams**, and **phishing URLs** — built to protect your phone whenever you open links in **Chrome or any other mobile browser**.

## What's Included

| Folder / File | Purpose |
| --- | --- |
| [`SPECIFICATION.md`](SPECIFICATION.md) | Complete phishing & quishing detection spec (scoring weights, rule catalog, API contract, SSRF safeguards, mobile protection tiers). |
| `backend/` | **FastAPI remote API server** (`server.py`), multi-layer phishing/UPI/Wi-Fi analyzer (`analyzer.py`), PIL QR sticker-tamper inspector (`qr_inspector.py`), and SSRF-safe DNS/redirect/TLS inspector (`network.py`). |
| `web/` | **Mobile-first PWA** with URL Scanner, live QR camera/upload detector, real scannable ISO/IEC 18004 QR test gallery, Phone Setup guide, live Spec viewer, Scan History, offline Service Worker, and Android Web Share Target API. |
| `extension/` | **Ready-to-load Chrome / Edge / Brave / Kiwi Browser / Firefox Android MV3 Extension** that automatically checks every website you open and shows an `OK` / `!` / `BAD` badge + warning banner. |
| `android/` | **Kotlin Android Companion starter** (`LinkCheckActivity.kt` + `ChromeUrlAccessibilityService.kt`) for system-wide link interception and Chrome address-bar monitoring. |
| `tests/` | Automated unit & API integration tests (`test_qshield.py`). |

## Quick Start (Local / Remote Server)

```bash
cd /home/antigravity/qshield
pip install -r requirements.txt   # already preinstalled in this environment
python3 -m uvicorn backend.server:app --host 0.0.0.0 --port 8080
```

Open `http://localhost:8080` in your browser. Interactive API docs are available at `http://localhost:8080/docs`.

## Using It on Your Phone

1. **Instant Mobile PWA + Share Menu (Android Chrome / iOS Safari):** Host QShield over HTTPS (e.g., Render, Railway, Fly.io, VPS, or Cloudflare Tunnel), open it on your phone, tap **Add to Home Screen**, and use **Share → QShield** from WhatsApp, SMS, Gmail, or Chrome.
2. **Automatic Browser Extension (MV3):** Load `extension/` as an unpacked extension in Chrome Desktop, Brave, Edge, or **Kiwi Browser on Android** for automatic Good/Caution/Bad badges and warning banners on every page.
3. **One-Tap Chrome Bookmarklet:** Copy the generated bookmarklet from the **Phone Setup** tab into mobile Chrome bookmarks.
4. **Native Android Interceptor:** Follow [`android/README.md`](android/README.md) to build `LinkCheckActivity` + `ChromeUrlAccessibilityService` for system-wide protection across Chrome, Edge, Brave, Samsung Internet, and Firefox.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Optional Threat Intelligence Keys

QShield runs 100% standalone with zero API keys. To enrich remote scans with third-party threat feeds, set:
- `GOOGLE_SAFE_BROWSING_KEY`
- `VIRUSTOTAL_API_KEY`
