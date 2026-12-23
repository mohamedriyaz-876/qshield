"""QShield multi-layer phishing URL and QR payload analysis engine."""

from __future__ import annotations

import ipaddress
import math
import re
import time
import unicodedata
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

# Multi-label public suffixes for accurate registrable-domain extraction
MULTI_PART_TLDS = {
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in", "nic.in", "res.in",
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk",
    "com.au", "net.au", "org.au", "gov.au", "edu.au",
    "co.jp", "ne.jp", "or.jp", "go.jp",
    "com.br", "com.mx", "com.sg", "com.hk", "co.nz", "co.za",
}

HIGH_RISK_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "click", "icu",
    "buzz", "vip", "support", "cam", "rest", "shop", "site", "online", "live",
    "club", "work", "loan", "win", "bid", "gq", "info", "cyou", "cfd", "sbs",
    "monster", "quest", "bond", "beauty", "hair",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "is.gd", "rb.gy", "shorturl.at",
    "rebrand.ly", "ow.ly", "buff.ly", "goo.gl", "tiny.cc", "bl.ink", "lnkd.in",
    "qr.ae", "u.to", "v.gd", "x.co", "bitly.com", "s.id", "t.ly",
}

DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file", "blob", "intent"}

DANGEROUS_EXTENSIONS = {
    ".apk", ".exe", ".scr", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".jar",
    ".dmg", ".pkg", ".sh", ".pif", ".hta", ".iso",
}

SUSPICIOUS_KEYWORDS = {
    "login", "signin", "sign-in", "log-in", "verify", "verification", "update",
    "secure", "security", "account", "suspend", "suspended", "urgent", "kyc",
    "otp", "refund", "cashback", "reward", "prize", "lottery", "winner",
    "unlock", "wallet", "password", "passcode", "billing", "invoice", "bank",
    "claim", "gift", "bonus", "helpdesk", "customer-care", "reactivate", "confirm",
    "pan-card", "aadhaar", "epfo", "challan", "electricity-bill", "disconnect",
}

UPI_SCAM_KEYWORDS = {
    "refund", "cashback", "reward", "prize", "lottery", "kyc", "otp", "winner",
    "bonus", "claim", "helpdesk", "customer care", "customercare", "support",
    "verify", "reversal", "olx", "army", "urgent", "penalty", "challan",
    "electricity", "disconnect", "blocked", "unblock", "receive",
}

# Curated brand -> canonical official registrable domains (global + India)
PROTECTED_BRANDS: dict[str, set[str]] = {
    "google": {"google.com", "google.co.in", "goo.gl", "accounts.google.com", "googleapis.com", "gmail.com", "youtube.com"},
    "paypal": {"paypal.com", "paypal.me"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "microsoftonline.com"},
    "amazon": {"amazon.com", "amazon.in", "amzn.to", "aws.amazon.com"},
    "netflix": {"netflix.com"},
    "whatsapp": {"whatsapp.com", "wa.me"},
    "instagram": {"instagram.com"},
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "linkedin": {"linkedin.com"},
    "github": {"github.com", "githubusercontent.com"},
    "cloudflare": {"cloudflare.com"},
    "dropbox": {"dropbox.com"},
    "onlinesbi": {"onlinesbi.sbi", "sbi.co.in", "bank.sbi"},
    "sbi": {"onlinesbi.sbi", "sbi.co.in", "bank.sbi", "sbicard.com"},
    "hdfcbank": {"hdfcbank.com"},
    "icicibank": {"icicibank.com"},
    "axisbank": {"axisbank.com"},
    "kotak": {"kotak.com"},
    "phonepe": {"phonepe.com"},
    "paytm": {"paytm.com", "paytmbank.com"},
    "gpay": {"pay.google.com", "google.com"},
    "npci": {"npci.org.in", "bhimupi.org.in"},
    "uidai": {"uidai.gov.in", "myaadhaar.uidai.gov.in"},
    "irctc": {"irctc.co.in"},
    "indiapost": {"indiapost.gov.in"},
    "incometax": {"incometax.gov.in"},
}

TRUSTED_DOMAINS: set[str] = {
    "google.com", "google.co.in", "youtube.com", "wikipedia.org", "github.com",
    "apple.com", "icloud.com", "microsoft.com", "office.com", "outlook.com",
    "amazon.com", "amazon.in", "netflix.com", "paypal.com", "whatsapp.com",
    "instagram.com", "facebook.com", "linkedin.com", "cloudflare.com", "mozilla.org",
    "onlinesbi.sbi", "sbi.co.in", "hdfcbank.com", "icicibank.com", "axisbank.com",
    "kotak.com", "phonepe.com", "paytm.com", "npci.org.in", "uidai.gov.in",
    "irctc.co.in", "indiapost.gov.in", "incometax.gov.in", "gov.in", "nic.in",
    "anthropic.com", "openai.com", "stackoverflow.com", "python.org",
}

# Known local test/demo malicious patterns
KNOWN_BAD_DOMAINS = {
    "evil-phish.example", "malware.testing.google.test", "fake-sbi-kyc.xyz",
    "paypa1-verify-account.top", "qr-scam-demo.icu",
}

LEET_MAP = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"})

SPEC_DATA: dict[str, Any] = {
    "name": "QShield Phishing & Quishing Detection Specification",
    "version": "1.0.0",
    "verdict_thresholds": {
        "SAFE": {"min": 0, "max": 24, "label": "Good URL", "color": "#059669"},
        "SUSPICIOUS": {"min": 25, "max": 59, "label": "Caution", "color": "#D97706"},
        "MALICIOUS": {"min": 60, "max": 100, "label": "Bad URL", "color": "#DC2626"},
    },
    "rules": [
        {"id": "DANGEROUS_SCHEME", "category": "Critical", "weight": 75, "description": "Blocks executable/data URI schemes (javascript:, data:, vbscript:, file:, intent:)."},
        {"id": "KNOWN_BAD_DOMAIN", "category": "Critical", "weight": 70, "description": "Host matches local threat blocklist."},
        {"id": "AUTHORITY_CONFUSION", "category": "Critical", "weight": 55, "description": "Uses @ before the real host to disguise the destination."},
        {"id": "HOMOGRAPH_MIXED_SCRIPT", "category": "Critical", "weight": 50, "description": "Mixes Latin characters with Cyrillic/Greek/Armenian confusables."},
        {"id": "TYPOSQUAT_BRAND", "category": "Critical", "weight": 42, "description": "Domain is within Levenshtein edit distance 1–2 of a protected global or Indian brand."},
        {"id": "BRAND_IMPERSONATION_SUBDOMAIN", "category": "Critical", "weight": 38, "description": "Protected brand name appears inside subdomain or path of an unrelated domain."},
        {"id": "RAW_IP_HOST", "category": "Critical", "weight": 38, "description": "Uses direct IPv4, IPv6, hex, octal, or integer IP instead of a domain name."},
        {"id": "DOUBLE_EXTENSION_EXEC", "category": "Critical", "weight": 38, "description": "Path serves risky executable/APK payloads or double extensions like .pdf.apk."},
        {"id": "UPI_SCAM_PATTERN", "category": "Critical", "weight": 35, "description": "UPI QR contains refund/KYC/lottery/helpdesk lures or invalid VPA format."},
        {"id": "REDIRECT_TO_MALICIOUS", "category": "Critical", "weight": 30, "description": "Remote redirect expansion resolves to a higher-risk final URL."},
        {"id": "TLS_CERT_ERROR", "category": "Elevated", "weight": 28, "description": "HTTPS certificate expired, invalid, or mismatched hostname."},
        {"id": "INSECURE_HTTP", "category": "Elevated", "weight": 15, "description": "Unencrypted http:// transport (+13 extra if login/payment terms present)."},
        {"id": "PUNYCODE_DOMAIN", "category": "Elevated", "weight": 26, "description": "Domain contains xn-- internationalized encoding label."},
        {"id": "WIFI_OPEN_NETWORK", "category": "Elevated", "weight": 24, "description": "QR code configures an unencrypted (nopass) Wi-Fi network."},
        {"id": "HIGH_RISK_TLD", "category": "Elevated", "weight": 22, "description": "Uses a top-level domain heavily abused in phishing campaigns."},
        {"id": "MULTI_HOP_REDIRECT", "category": "Elevated", "weight": 22, "description": "3 or more HTTP redirects observed while expanding the link."},
        {"id": "NON_STANDARD_PORT", "category": "Elevated", "weight": 20, "description": "Explicit network port outside 80 and 443."},
        {"id": "UPI_PREFILLED_HIGH_AMOUNT", "category": "Elevated", "weight": 20, "description": "UPI QR pre-fills amount >= 5000 without verified merchant category code."},
        {"id": "URL_SHORTENER", "category": "Elevated", "weight": 18, "description": "Shortened link conceals the true final destination."},
        {"id": "SUSPICIOUS_KEYWORDS", "category": "Elevated", "weight": 16, "description": "Multiple phishing/urgency lure terms in host or path."},
        {"id": "DNS_UNRESOLVED", "category": "Elevated", "weight": 18, "description": "Domain failed DNS resolution during remote check."},
        {"id": "HIGH_DOMAIN_ENTROPY", "category": "Low", "weight": 14, "description": "High Shannon entropy suggests randomly generated (DGA) domain."},
        {"id": "EXCESSIVE_SUBDOMAINS", "category": "Low", "weight": 12, "description": "4 or more dot-separated labels in hostname."},
        {"id": "PERCENT_OBFUSCATION", "category": "Low", "weight": 12, "description": "Heavy %XX encoding in URL obscuring characters."},
        {"id": "EXCESSIVE_HYPHENS", "category": "Low", "weight": 12, "description": "3 or more hyphens inside the hostname."},
        {"id": "DIGIT_SUBSTITUTION", "category": "Low", "weight": 10, "description": "Leetspeak digits mimicking letters in domain label."},
        {"id": "LONG_URL", "category": "Low", "weight": 8, "description": "Excessive URL length (>100 chars; +16 if >180 chars)."},
        {"id": "QR_TAMPER_INDICATOR", "category": "Elevated", "weight": 22, "description": "Visual overlay seam, poor quiet zone, or geometry anomaly in QR image."},
    ],
    "protected_brands_count": len(PROTECTED_BRANDS),
    "trusted_domains_count": len(TRUSTED_DOMAINS),
    "high_risk_tlds": sorted(HIGH_RISK_TLDS),
}


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def extract_registrable_domain(host: str) -> str:
    """Return registrable domain (eTLD+1 approximation) in lowercase."""
    h = host.strip().lower().rstrip(".")
    if not h:
        return ""
    parts = h.split(".")
    if len(parts) <= 2:
        return h
    last_two = ".".join(parts[-2:])
    if last_two in MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _is_ip_like(host: str) -> tuple[bool, str]:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True, "Direct IP address"
    except ValueError:
        pass
    # Hex / octal / dword obfuscated IPv4
    if re.fullmatch(r"0x[0-9a-fA-F]+", clean):
        return True, "Hex-encoded IP address"
    if re.fullmatch(r"\d{8,10}", clean):
        return True, "Decimal integer IP address"
    parts = clean.split(".")
    if len(parts) == 4 and all(re.fullmatch(r"(0x[0-9a-fA-F]+|\d+)", p) for p in parts):
        return True, "Obfuscated IPv4 address"
    return False, ""


def _detect_mixed_script(host: str) -> list[str]:
    scripts: set[str] = set()
    for ch in host:
        if not ch.isalpha():
            continue
        try:
            name = unicodedata.name(ch)
        except ValueError:
            continue
        if "LATIN" in name:
            scripts.add("Latin")
        elif "CYRILLIC" in name:
            scripts.add("Cyrillic")
        elif "GREEK" in name:
            scripts.add("Greek")
        elif "ARMENIAN" in name:
            scripts.add("Armenian")
        elif "HEBREW" in name:
            scripts.add("Hebrew")
        elif "ARABIC" in name:
            scripts.add("Arabic")
    return sorted(scripts)


def _add_signal(
    signals: list[dict[str, Any]],
    rule_id: str,
    severity: str,
    weight: int,
    title: str,
    detail: str,
) -> None:
    signals.append({
        "id": rule_id,
        "severity": severity,
        "weight": weight,
        "title": title,
        "detail": detail,
    })


def _verdict_from_score(score: int) -> tuple[str, str]:
    if score >= 60:
        return "MALICIOUS", "Bad URL"
    if score >= 25:
        return "SUSPICIOUS", "Caution"
    return "SAFE", "Good URL"


def _build_recommendations(verdict: str, payload_type: str, signals: list[dict[str, Any]]) -> list[str]:
    ids = {s["id"] for s in signals}
    recs: list[str] = []
    if verdict == "MALICIOUS":
        recs.append("Do NOT open this link, enter passwords/OTPs, or approve any payment.")
        if payload_type == "UPI_PAYMENT":
            recs.append("Remember: you NEVER need to scan a QR code or enter your UPI PIN to receive money.")
        else:
            recs.append("Navigate directly by typing the official website or using the verified app.")
    elif verdict == "SUSPICIOUS":
        recs.append("Verify the sender and domain spelling carefully before proceeding.")
        if "URL_SHORTENER" in ids:
            recs.append("Wait for full redirect expansion before tapping shortened links in Chrome.")
        if "INSECURE_HTTP" in ids:
            recs.append("Avoid typing any credentials or card details over unencrypted http://.")
        if "WIFI_OPEN_NETWORK" in ids:
            recs.append("Avoid banking or sensitive logins on open, unencrypted Wi-Fi networks.")
    else:
        recs.append("No phishing indicators detected. Still verify HTTPS padlock before entering sensitive data.")
    return recs


def _summarize(verdict: str, payload_type: str, signals: list[dict[str, Any]]) -> str:
    if payload_type == "UPI_PAYMENT":
        if verdict == "MALICIOUS":
            return "High-risk UPI payment QR detected with scam/impersonation indicators."
        if verdict == "SUSPICIOUS":
            return "UPI QR contains caution flags. Confirm the recipient name and amount before paying."
        return "UPI QR format looks valid. Always verify the merchant name in your UPI app."
    if payload_type == "WIFI":
        if verdict != "SAFE":
            return "QR configures an unencrypted or suspicious Wi-Fi network."
        return "Standard encrypted Wi-Fi QR configuration."
    if verdict == "MALICIOUS":
        top = signals[0]["title"] if signals else "Multiple phishing indicators"
        return f"Likely phishing or malicious link: {top}."
    if verdict == "SUSPICIOUS":
        top = signals[0]["title"] if signals else "Risk signals present"
        return f"Proceed with caution: {top}."
    return "Looks safe — no phishing, homograph, or impersonation indicators found."


def _analyze_upi(raw: str) -> dict[str, Any]:
    signals: list[dict[str, Any]] = []
    parsed = urlparse(raw)
    qs = {k.lower(): v[0] for k, v in parse_qs(parsed.query, keep_blank_values=True).items()}
    pa = qs.get("pa", "").strip()
    pn = qs.get("pn", "").strip()
    am = qs.get("am", "").strip()
    mc = qs.get("mc", "").strip()
    tn = qs.get("tn", "").strip()
    cu = qs.get("cu", "INR").strip()

    if not pa or not re.fullmatch(r"[a-zA-Z0-9._-]{2,}@[a-zA-Z0-9.-]{2,}", pa):
        _add_signal(signals, "UPI_SCAM_PATTERN", "critical", 45, "Malformed or missing UPI ID (VPA)", f"Payee address '{pa or '(empty)'}' is not a valid UPI VPA.")

    combined = f"{pa} {pn} {tn}".lower()
    matched_scam = [kw for kw in UPI_SCAM_KEYWORDS if kw in combined]
    if matched_scam:
        _add_signal(
            signals,
            "UPI_SCAM_PATTERN",
            "critical",
            35 + min(20, (len(matched_scam) - 1) * 8),
            "UPI social-engineering lure detected",
            f"Payee/note mentions high-risk terms: {', '.join(sorted(set(matched_scam))[:5])}.",
        )

    # Check numeric amount
    amount_val: float | None = None
    if am:
        try:
            amount_val = float(am)
        except ValueError:
            _add_signal(signals, "UPI_SCAM_PATTERN", "high", 25, "Invalid UPI amount field", f"Amount '{am}' could not be parsed.")
        else:
            if amount_val >= 5000 and not mc:
                _add_signal(
                    signals,
                    "UPI_PREFILLED_HIGH_AMOUNT",
                    "medium",
                    26,
                    "High pre-filled payment without merchant code",
                    f"QR forces {cu} {amount_val:,.2f} with no verified merchant category code (mc).",
                )
            elif amount_val >= 500 and ("refund" in combined or "cashback" in combined or "receive" in combined):
                _add_signal(
                    signals,
                    "UPI_SCAM_PATTERN",
                    "critical",
                    30,
                    "Fake refund/receive QR trap",
                    f"Refund/cashback QR asks you to PAY {cu} {amount_val:,.2f}. Receiving money never uses a payment QR.",
                )

    score = min(100, sum(s["weight"] for s in signals))
    verdict, label = _verdict_from_score(score)
    if verdict == "MALICIOUS":
        label = "Fake / Scam QR"
    elif verdict == "SUSPICIOUS":
        label = "Caution QR"
    else:
        label = "Valid UPI QR"

    return {
        "input": raw,
        "normalized_url": raw,
        "payload_type": "UPI_PAYMENT",
        "parsed_details": {"pa": pa, "pn": pn, "am": am, "cu": cu, "mc": mc, "tn": tn},
        "score": score,
        "verdict": verdict,
        "label": label,
        "summary": _summarize(verdict, "UPI_PAYMENT", signals),
        "signals": signals,
        "recommendations": _build_recommendations(verdict, "UPI_PAYMENT", signals),
    }


def _analyze_wifi(raw: str) -> dict[str, Any]:
    signals: list[dict[str, Any]] = []
    fields: dict[str, str] = {}
    body = raw[5:] if raw.upper().startswith("WIFI:") else raw
    for part in body.split(";"):
        if ":" in part:
            k, v = part.split(":", 1)
            fields[k.upper()] = v

    auth = fields.get("T", "").lower()
    ssid = fields.get("S", "")
    hidden = fields.get("H", "").lower() == "true"

    if auth in {"", "nopass", "none"}:
        _add_signal(
            signals,
            "WIFI_OPEN_NETWORK",
            "medium",
            28,
            "Open unencrypted Wi-Fi QR",
            f"Network '{ssid or 'Unknown'}' uses no encryption — traffic can be intercepted (evil twin / MITM risk).",
        )
    if auth == "wep":
        _add_signal(
            signals,
            "WIFI_WEAK_SECURITY",
            "medium",
            20,
            "Weak WEP Wi-Fi encryption",
            "WEP encryption is broken and unsafe for sensitive browsing.",
        )
    if hidden:
        _add_signal(
            signals,
            "WIFI_HIDDEN_SSID",
            "low",
            12,
            "Hidden Wi-Fi SSID",
            "Hidden SSIDs can be used to track or stealthily connect devices.",
        )
    if re.search(r"free|airport|starbucks|public|govt|5g_free|guest", ssid, re.I):
        _add_signal(
            signals,
            "WIFI_LURE_SSID",
            "medium",
            15,
            "Lure-style public Wi-Fi name",
            f"SSID '{ssid}' resembles common rogue hotspot lure names.",
        )

    score = min(100, sum(s["weight"] for s in signals))
    verdict, label = _verdict_from_score(score)
    return {
        "input": raw,
        "normalized_url": raw,
        "payload_type": "WIFI",
        "parsed_details": {"ssid": ssid, "auth": auth or "nopass", "hidden": hidden},
        "score": score,
        "verdict": verdict,
        "label": "Unsafe Wi-Fi QR" if verdict == "MALICIOUS" else ("Caution Wi-Fi" if verdict == "SUSPICIOUS" else "Safe Wi-Fi QR"),
        "summary": _summarize(verdict, "WIFI", signals),
        "signals": signals,
        "recommendations": _build_recommendations(verdict, "WIFI", signals),
    }


def analyze_url(raw_input: str) -> dict[str, Any]:
    """Run deterministic lexical, structural, homograph, and payload analysis."""
    start = time.perf_counter()
    raw = (raw_input or "").strip()
    if not raw:
        return {
            "input": "",
            "normalized_url": "",
            "payload_type": "EMPTY",
            "score": 0,
            "verdict": "SAFE",
            "label": "No Input",
            "summary": "Enter a URL or scan a QR code to inspect.",
            "signals": [],
            "recommendations": [],
            "scan_time_ms": 0.0,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    lower = raw.lower()

    # 1. Special QR payload handlers
    if lower.startswith("upi://"):
        res = _analyze_upi(raw)
        res["scan_time_ms"] = round((time.perf_counter() - start) * 1000, 2)
        res["checked_at"] = datetime.now(timezone.utc).isoformat()
        return res

    if lower.startswith("wifi:"):
        res = _analyze_wifi(raw)
        res["scan_time_ms"] = round((time.perf_counter() - start) * 1000, 2)
        res["checked_at"] = datetime.now(timezone.utc).isoformat()
        return res

    # Dangerous URI schemes
    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*):", raw)
    if scheme_match and scheme_match.group(1).lower() in DANGEROUS_SCHEMES:
        scheme = scheme_match.group(1).lower()
        signals = [{
            "id": "DANGEROUS_SCHEME",
            "severity": "critical",
            "weight": 75,
            "title": f"Dangerous URI scheme ({scheme}:)",
            "detail": f"The '{scheme}:' scheme can execute scripts, spoof content, or launch unwanted app actions.",
        }]
        return {
            "input": raw,
            "normalized_url": raw,
            "payload_type": "DANGEROUS_URI",
            "score": 75,
            "verdict": "MALICIOUS",
            "label": "Bad URL",
            "summary": f"Dangerous {scheme}: URI scheme blocked.",
            "signals": signals,
            "recommendations": _build_recommendations("MALICIOUS", "DANGEROUS_URI", signals),
            "scan_time_ms": round((time.perf_counter() - start) * 1000, 2),
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    # Check SMS/TEL/MAILTO
    if lower.startswith(("smsto:", "sms:", "tel:", "mailto:")):
        signals: list[dict[str, Any]] = []
        ptype = scheme_match.group(1).upper() if scheme_match else "CONTACT"
        if any(kw in lower for kw in ("otp", "kyc", "verify", "bank", "urgent", "blocked", "lottery", "prize")):
            _add_signal(
                signals,
                "SUSPICIOUS_KEYWORDS",
                "high",
                45,
                "Suspicious pre-filled message lure",
                "QR opens a call/SMS/email containing high-risk social-engineering keywords (OTP/KYC/prize).",
            )
        else:
            _add_signal(
                signals,
                "CONTACT_ACTION_QR",
                "low",
                12,
                f"Direct {ptype} action",
                "Verify the recipient number or email address before sending.",
            )
        score = min(100, sum(s["weight"] for s in signals))
        verdict, label = _verdict_from_score(score)
        return {
            "input": raw,
            "normalized_url": raw,
            "payload_type": ptype,
            "score": score,
            "verdict": verdict,
            "label": label,
            "summary": _summarize(verdict, ptype, signals),
            "signals": signals,
            "recommendations": _build_recommendations(verdict, ptype, signals),
            "scan_time_ms": round((time.perf_counter() - start) * 1000, 2),
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }

    # Extract embedded URL if plain text was passed
    url_candidate = raw
    payload_type = "URL"
    if "://" not in raw:
        embedded = re.search(r"(https?://\S+)", raw, re.I)
        if embedded:
            url_candidate = embedded.group(1)
        elif re.match(r"^[a-zA-Z0-9\u00a0-\uffff._-]+(\.[a-zA-Z0-9\u00a0-\uffff-]+)+(:\d+)?([/?#].*)?$", raw) or "@" in raw and "." in raw:
            url_candidate = f"http://{raw}" if raw.startswith(("127.", "10.", "192.168.")) else f"https://{raw}"
        else:
            # Pure text scan
            payload_type = "TEXT"
            signals = []
            hits = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lower]
            if len(hits) >= 2:
                _add_signal(
                    signals,
                    "SUSPICIOUS_KEYWORDS",
                    "medium",
                    28,
                    "Phishing language in QR text",
                    f"Text contains multiple lure terms: {', '.join(hits[:5])}.",
                )
            score = min(100, sum(s["weight"] for s in signals))
            verdict, label = _verdict_from_score(score)
            return {
                "input": raw,
                "normalized_url": raw,
                "payload_type": "TEXT",
                "score": score,
                "verdict": verdict,
                "label": "Caution Text" if verdict == "SUSPICIOUS" else ("Bad Text" if verdict == "MALICIOUS" else "Safe Text"),
                "summary": _summarize(verdict, "TEXT", signals),
                "signals": signals,
                "recommendations": _build_recommendations(verdict, "TEXT", signals),
                "scan_time_ms": round((time.perf_counter() - start) * 1000, 2),
                "checked_at": datetime.now(timezone.utc).isoformat(),
            }

    parsed = urlparse(url_candidate)
    scheme = (parsed.scheme or "http").lower()
    netloc_raw = parsed.netloc
    has_at = "@" in netloc_raw
    host_port = netloc_raw.split("@")[-1] if has_at else netloc_raw

    # Parse hostname & port cleanly (handling IPv6 brackets)
    port: int | None = None
    if host_port.startswith("[") and "]" in host_port:
        host = host_port[: host_port.index("]") + 1]
        rest = host_port[host_port.index("]") + 1 :]
        if rest.startswith(":") and rest[1:].isdigit():
            port = int(rest[1:])
    elif ":" in host_port:
        h_part, p_part = host_port.rsplit(":", 1)
        host = h_part
        if p_part.isdigit():
            port = int(p_part)
    else:
        host = host_port

    host_lower = host.lower().strip(".")
    decoded_path = unquote(parsed.path or "")
    decoded_query = unquote(parsed.query or "")
    full_lower = f"{host_lower}{decoded_path}?{decoded_query}".lower()
    reg_domain = extract_registrable_domain(host_lower)
    tld = reg_domain.split(".")[-1] if "." in reg_domain else ""

    signals = []
    critical_tamper = False

    # 2. Known local bad list
    if reg_domain in KNOWN_BAD_DOMAINS or host_lower in KNOWN_BAD_DOMAINS:
        critical_tamper = True
        _add_signal(signals, "KNOWN_BAD_DOMAIN", "critical", 70, "Known malicious domain", f"{host_lower} matches the local threat blocklist.")

    # 3. @ authority confusion
    if has_at:
        critical_tamper = True
        fake_prefix = netloc_raw.split("@")[0]
        _add_signal(
            signals,
            "AUTHORITY_CONFUSION",
            "critical",
            55,
            "Authority confusion (@ symbol trap)",
            f"Browser ignores '{fake_prefix}@' and actually connects to '{host_lower}'.",
        )

    # 4. Mixed-script homograph attack
    scripts = _detect_mixed_script(host_lower)
    if len(scripts) > 1 or any(s in scripts for s in ("Cyrillic", "Greek", "Armenian")):
        critical_tamper = True
        _add_signal(
            signals,
            "HOMOGRAPH_MIXED_SCRIPT",
            "critical",
            50,
            "IDN homograph attack suspected",
            f"Domain mixes {', '.join(scripts)} characters to visually spoof a legitimate brand.",
        )

    # 5. Punycode label
    if "xn--" in host_lower:
        critical_tamper = True
        try:
            decoded_host = host_lower.encode("ascii").decode("idna")
        except Exception:
            decoded_host = host_lower
        _add_signal(
            signals,
            "PUNYCODE_DOMAIN",
            "high",
            26,
            "Punycode / internationalized domain",
            f"Encoded ACE label 'xn--' decodes to '{decoded_host}', often used for lookalike domains.",
        )

    # 6. Raw or obfuscated IP host
    is_ip, ip_reason = _is_ip_like(host_lower)
    if is_ip:
        critical_tamper = True
        _add_signal(
            signals,
            "RAW_IP_HOST",
            "critical",
            38,
            ip_reason,
            f"Site uses raw address '{host_lower}' instead of a verifiable domain name.",
        )

    # 7. Dangerous extensions / double extension
    path_lower = decoded_path.lower()
    if any(path_lower.endswith(ext) for ext in DANGEROUS_EXTENSIONS):
        critical_tamper = True
        is_double = bool(re.search(r"\.(pdf|doc|docx|jpg|png|txt|xlsx)\.(apk|exe|scr|msi|bat|cmd|js)$", path_lower))
        _add_signal(
            signals,
            "DOUBLE_EXTENSION_EXEC",
            "critical",
            48 if is_double else 38,
            "Double-extension malware lure" if is_double else "Direct executable/APK download",
            f"Path '{decoded_path}' serves a high-risk installable or executable file.",
        )

    # 8. Brand impersonation: subdomain placement & typosquatting
    labels = host_lower.split(".")
    reg_label = reg_domain.split(".")[0] if reg_domain else ""
    reg_label_clean = reg_label.translate(LEET_MAP)
    is_official = False

    for brand, official_domains in PROTECTED_BRANDS.items():
        if reg_domain in official_domains or host_lower in official_domains or any(host_lower.endswith("." + d) for d in official_domains):
            is_official = True
            break

    if not is_official and not is_ip:
        typo_found = False
        sub_found = False
        sub_text = ".".join(labels[:-2]) if len(labels) > 2 else ""

        for brand, official_domains in PROTECTED_BRANDS.items():
            # Check exact brand embedded inside subdomain or combined domain label (e.g. paypal-secure.xyz, hdfcbank.verify.icu)
            if len(brand) >= 4 and not sub_found:
                if brand in sub_text or (brand in reg_label and reg_label != brand) or (brand in reg_label_clean and reg_label_clean != brand and any(c.isdigit() for c in reg_label)):
                    # Avoid benign words like 'apple' in 'pineapple' by simple boundary heuristic
                    if re.search(rf"(^|[^a-z]){re.escape(brand)}([^a-z]|$)", f"{sub_text}.{reg_label}") or brand in reg_label_clean and any(c.isdigit() for c in reg_label):
                        sub_found = True
                        critical_tamper = True
                        _add_signal(
                            signals,
                            "BRAND_IMPERSONATION_SUBDOMAIN",
                            "critical",
                            38,
                            f"Possible {brand.upper()} impersonation",
                            f"'{brand}' appears in '{host_lower}', which is NOT an official {brand} domain ({', '.join(sorted(official_domains)[:2])}).",
                        )
                        continue

            # Check Levenshtein typosquatting against registrable label or hyphen chunks
            candidates = [reg_label, reg_label_clean] + [c for c in reg_label.split("-") if len(c) >= 4]
            if len(brand) >= 5 and not typo_found and not sub_found:
                for cand in candidates:
                    dist = _levenshtein(cand, brand)
                    if 1 <= dist <= (2 if len(brand) >= 7 else 1):
                        typo_found = True
                        critical_tamper = True
                        _add_signal(
                            signals,
                            "TYPOSQUAT_BRAND",
                            "critical",
                            42,
                            f"Lookalike / typosquat of {brand.upper()}",
                            f"Domain label '{cand}' is only {dist} edit(s) away from '{brand}'.",
                        )
                        break

    # 9. High-risk TLD
    if tld in HIGH_RISK_TLDS and not is_official:
        _add_signal(
            signals,
            "HIGH_RISK_TLD",
            "medium",
            22,
            f"High-risk TLD (.{tld})",
            f"Top-level domain '.{tld}' is frequently abused in phishing and fake QR campaigns.",
        )

    # 10. URL Shortener
    if reg_domain in URL_SHORTENERS or host_lower in URL_SHORTENERS:
        _add_signal(
            signals,
            "URL_SHORTENER",
            "medium",
            18,
            "URL shortener hides destination",
            f"Shortener '{host_lower}' conceals the true website; use deep check to expand before opening.",
        )

    # 11. Insecure HTTP
    sensitive_hit = any(k in full_lower for k in ("login", "signin", "bank", "pay", "kyc", "otp", "password", "account", "verify", "upi", "wallet"))
    if scheme == "http":
        w = 28 if sensitive_hit else 15
        _add_signal(
            signals,
            "INSECURE_HTTP",
            "high" if sensitive_hit else "medium",
            w,
            "Unencrypted HTTP connection" + (" on sensitive page" if sensitive_hit else ""),
            "Traffic over http:// is not encrypted and lacks TLS identity verification.",
        )

    # 12. Non-standard port
    if port is not None and port not in (80, 443):
        _add_signal(
            signals,
            "NON_STANDARD_PORT",
            "medium",
            20,
            f"Non-standard port (:{port})",
            f"Legitimate web services rarely run public links on port {port}.",
        )

    # 13. Suspicious keywords
    if not is_official:
        kw_hits = sorted({kw for kw in SUSPICIOUS_KEYWORDS if kw in full_lower})
        if len(kw_hits) >= 2:
            kw_weight = min(28, 12 + len(kw_hits) * 4)
            _add_signal(
                signals,
                "SUSPICIOUS_KEYWORDS",
                "medium" if kw_weight < 24 else "high",
                kw_weight,
                f"{len(kw_hits)} phishing lure keywords found",
                f"Matched terms: {', '.join(kw_hits[:6])}.",
            )
        elif len(kw_hits) == 1 and tld in HIGH_RISK_TLDS:
            _add_signal(
                signals,
                "SUSPICIOUS_KEYWORDS",
                "low",
                10,
                "Suspicious keyword on risky TLD",
                f"Term '{kw_hits[0]}' paired with '.{tld}'.",
            )

    # 14. Subdomain depth
    if not is_ip and len(labels) >= 4 and not is_official:
        _add_signal(
            signals,
            "EXCESSIVE_SUBDOMAINS",
            "low",
            12,
            f"Excessive subdomains ({len(labels)} labels)",
            f"Deeply nested hostname '{host_lower}' is commonly used to push the real domain out of view on phones.",
        )

    # 15. Hyphens & leetspeak digit substitution
    hyphen_count = host_lower.count("-")
    if hyphen_count >= 3 and not is_official:
        _add_signal(
            signals,
            "EXCESSIVE_HYPHENS",
            "low",
            12,
            f"Excessive hyphens ({hyphen_count})",
            "Phishing domains frequently chain words with multiple hyphens.",
        )
    if re.search(r"[a-z][0135][a-z]|[0135][a-z]{2,}", reg_label) and not is_official and not is_ip:
        _add_signal(
            signals,
            "DIGIT_SUBSTITUTION",
            "low",
            10,
            "Digit-for-letter substitution",
            f"Label '{reg_label}' mixes digits inside letters (common leetspeak spoofing).",
        )

    # 16. Long URL & percent obfuscation
    if len(url_candidate) > 180:
        _add_signal(signals, "LONG_URL", "medium", 16, f"Very long URL ({len(url_candidate)} chars)", "Long URLs hide malicious parameters on mobile screens.")
    elif len(url_candidate) > 100:
        _add_signal(signals, "LONG_URL", "low", 8, f"Long URL ({len(url_candidate)} chars)", "Length exceeds typical clean links.")

    pct_count = len(re.findall(r"%[0-9a-fA-F]{2}", url_candidate))
    if pct_count >= 5:
        _add_signal(signals, "PERCENT_OBFUSCATION", "low", 12, f"Heavy URL encoding ({pct_count} tokens)", "Repeated %XX sequences can obscure malicious paths or redirects.")

    # 17. High Shannon entropy (DGA check)
    if not is_ip and not is_official and len(reg_label) >= 10:
        ent = _shannon_entropy(reg_label)
        if ent >= 3.6:
            _add_signal(
                signals,
                "HIGH_DOMAIN_ENTROPY",
                "low",
                14,
                f"High domain randomness (entropy {ent:.2f})",
                f"'{reg_label}' looks randomly generated (typical of disposable phishing or DGA domains).",
            )

    # 18. Trusted baseline check
    is_trusted = (reg_domain in TRUSTED_DOMAINS or reg_domain.endswith(".gov.in") or reg_domain.endswith(".nic.in")) and scheme == "https" and not critical_tamper
    raw_score = sum(s["weight"] for s in signals)
    if is_trusted:
        score = min(10, max(0, raw_score))
        signals.insert(0, {
            "id": "TRUSTED_DOMAIN",
            "severity": "info",
            "weight": 0,
            "title": "Verified trusted domain",
            "detail": f"'{reg_domain}' matches QShield's curated allowlist over HTTPS.",
        })
    else:
        score = min(100, raw_score)

    verdict, label = _verdict_from_score(score)
    signals_sorted = sorted(signals, key=lambda x: x["weight"], reverse=True)

    return {
        "input": raw,
        "normalized_url": url_candidate,
        "payload_type": payload_type,
        "host": host_lower,
        "registrable_domain": reg_domain,
        "scheme": scheme,
        "score": score,
        "verdict": verdict,
        "label": label,
        "summary": _summarize(verdict, payload_type, signals_sorted),
        "signals": signals_sorted,
        "recommendations": _build_recommendations(verdict, payload_type, signals_sorted),
        "scan_time_ms": round((time.perf_counter() - start) * 1000, 2),
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
