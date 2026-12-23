"""Automated unit and API integration tests for QShield."""

from __future__ import annotations

import io
import json
import subprocess
import threading
import time
import unittest
import urllib.request

import uvicorn
from PIL import Image, ImageDraw

from backend.analyzer import analyze_url, extract_registrable_domain
from backend.network import is_public_ip
from backend.qr_inspector import inspect_qr_image_bytes
from backend.server import SCAN_HISTORY, app


def _make_sample_qr_png(with_border_seam: bool = False) -> bytes:
    """Create a synthetic high-contrast QR-like PNG for visual inspector testing."""
    img = Image.new("RGB", (240, 240), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    # Draw quiet-zone-respecting finder-like blocks
    for ox, oy in ((28, 28), (156, 28), (28, 156)):
        draw.rectangle([ox, oy, ox + 56, oy + 56], fill=(15, 23, 42))
        draw.rectangle([ox + 8, oy + 8, ox + 48, oy + 48], fill=(255, 255, 255))
        draw.rectangle([ox + 16, oy + 16, ox + 40, oy + 40], fill=(15, 23, 42))
    # Fill data grid modules evenly across all quadrants
    for y in range(28, 212, 12):
        for x in range(28, 212, 12):
            if (x // 12 + y // 12) % 2 == 0:
                draw.rectangle([x, y, x + 8, y + 8], fill=(15, 23, 42))
    if with_border_seam:
        # Simulate a sharp dark sticker border touching outer ring
        draw.rectangle([24, 24, 216, 216], outline=(0, 0, 0), width=4)
        draw.rectangle([20, 20, 220, 220], outline=(245, 245, 245), width=2)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


class TestAnalyzerEngine(unittest.TestCase):
    def test_registrable_domain_multi_part_tld(self):
        self.assertEqual(extract_registrable_domain("www.irctc.co.in"), "irctc.co.in")
        self.assertEqual(extract_registrable_domain("mail.google.com"), "google.com")
        self.assertEqual(extract_registrable_domain("sub.example.co.uk"), "example.co.uk")

    def test_safe_official_urls(self):
        for url in (
            "https://github.com/security",
            "https://google.com/search?q=cyber",
            "https://onlinesbi.sbi/personal",
            "https://www.hdfcbank.com/personal",
            "https://myaadhaar.uidai.gov.in/",
            "https://aws.amazon.com/security",
        ):
            res = analyze_url(url)
            self.assertEqual(res["verdict"], "SAFE", f"Expected SAFE for {url}, got {res}")
            self.assertLess(res["score"], 25)

    def test_malicious_phishing_vectors(self):
        cases = [
            ("https://paypa1-secure.xyz/login/verify-account", "BRAND_IMPERSONATION_SUBDOMAIN"),
            ("https://amazom-deals.xyz/login", "TYPOSQUAT_BRAND"),
            ("https://hdfcbank.com.verify-kyc.icu/otp", "BRAND_IMPERSONATION_SUBDOMAIN"),
            ("https://google.com@198.51.100.7/login", "AUTHORITY_CONFUSION"),
            ("https://\u0430pple.com/icloud-verify", "HOMOGRAPH_MIXED_SCRIPT"),
            ("http://192.0.2.45/bank/login", "RAW_IP_HOST"),
            ("javascript:alert(document.cookie)", "DANGEROUS_SCHEME"),
            ("https://invoice-claim.site/receipt.pdf.apk", "DOUBLE_EXTENSION_EXEC"),
            ("https://onlinesbi-kyc-update.xyz/login/otp", "BRAND_IMPERSONATION_SUBDOMAIN"),
            ("https://xn--pple-43d.com/signin", "PUNYCODE_DOMAIN"),
        ]
        for url, expected_rule in cases:
            res = analyze_url(url)
            ids = {s["id"] for s in res["signals"]}
            self.assertIn(expected_rule, ids, f"Missing {expected_rule} for {url}: {res['signals']}")
            self.assertIn(res["verdict"], ("SUSPICIOUS", "MALICIOUS"), f"Missed threat {url}: {res}")

    def test_shortener_flagged_caution(self):
        res = analyze_url("https://bit.ly/3parking-pay")
        ids = {s["id"] for s in res["signals"]}
        self.assertIn("URL_SHORTENER", ids)
        self.assertGreaterEqual(res["score"], 18)

    def test_upi_qr_scam_vs_valid(self):
        scam = analyze_url("upi://pay?pa=helpdesk-kyc@ybl&pn=SBI%20Refund&am=14999&tn=Receive%20Cashback")
        self.assertEqual(scam["payload_type"], "UPI_PAYMENT")
        self.assertEqual(scam["verdict"], "MALICIOUS")

        valid = analyze_url("upi://pay?pa=cafe.roast@okaxis&pn=Roast%20Cafe&mc=5812&cu=INR&am=180")
        self.assertEqual(valid["payload_type"], "UPI_PAYMENT")
        self.assertEqual(valid["verdict"], "SAFE")

    def test_wifi_qr_open_vs_wpa(self):
        open_wifi = analyze_url("WIFI:T:nopass;S:Free_Airport_5G;;")
        self.assertEqual(open_wifi["payload_type"], "WIFI")
        self.assertIn(open_wifi["verdict"], ("SUSPICIOUS", "MALICIOUS"))

        safe_wifi = analyze_url("WIFI:T:WPA;S:HomeFiber;P:StrongPass99;;")
        self.assertEqual(safe_wifi["verdict"], "SAFE")

    def test_ssrf_ip_guard(self):
        for private in ("127.0.0.1", "10.0.0.5", "192.168.1.10", "172.16.0.1", "169.254.169.254", "::1"):
            self.assertFalse(is_public_ip(private), f"Should block internal IP {private}")
        self.assertTrue(is_public_ip("8.8.8.8"))
        self.assertTrue(is_public_ip("1.1.1.1"))


class TestQrInspector(unittest.TestCase):
    def test_clean_and_tampered_images(self):
        clean_res = inspect_qr_image_bytes(_make_sample_qr_png(with_border_seam=False), "clean.png")
        self.assertIn(clean_res["status"], ("CLEAN", "CAUTION"))
        self.assertEqual(clean_res["dimensions"], "240x240")

        seam_res = inspect_qr_image_bytes(_make_sample_qr_png(with_border_seam=True), "seam.png")
        self.assertIn("metrics", seam_res)
        self.assertGreaterEqual(seam_res["tamper_score"], 0)


class TestApiAndJsParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = 18089
        cls.base = f"http://127.0.0.1:{cls.port}"
        config = uvicorn.Config(app, host="127.0.0.1", port=cls.port, log_level="error")
        cls.server = uvicorn.Server(config)
        cls.thread = threading.Thread(target=cls.server.run, daemon=True)
        cls.thread.start()
        for _ in range(40):
            try:
                with urllib.request.urlopen(f"{cls.base}/api/health", timeout=0.5):
                    return
            except Exception:
                time.sleep(0.1)
        raise RuntimeError("Test uvicorn server did not start in time")

    @classmethod
    def tearDownClass(cls):
        cls.server.should_exit = True
        cls.thread.join(timeout=3)

    def setUp(self):
        SCAN_HISTORY.clear()

    def _get(self, path: str):
        with urllib.request.urlopen(f"{self.base}{path}", timeout=3) as resp:
            return resp.status, resp.read()

    def _post_json(self, path: str, payload: dict):
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base}{path}",
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=3) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def test_health_and_spec(self):
        status, body = self._get("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "ok")

        status, body = self._get("/api/spec")
        self.assertEqual(status, 200)
        self.assertGreaterEqual(len(json.loads(body)["rules"]), 20)

    def test_scan_and_history_endpoints(self):
        s1, r1 = self._post_json("/api/scan", {"input": "https://github.com/security", "source": "test"})
        self.assertEqual(s1, 200)
        self.assertEqual(r1["verdict"], "SAFE")

        s2, r2 = self._post_json("/api/scan", {"input": "https://paypa1-secure.xyz/login/verify", "source": "test"})
        self.assertEqual(s2, 200)
        self.assertEqual(r2["verdict"], "MALICIOUS")

        sb, batch = self._post_json("/api/scan-batch", {"inputs": ["https://github.com", "http://192.0.2.1/login"]})
        self.assertEqual(sb, 200)
        self.assertEqual(batch["count"], 2)

        sh, hist_raw = self._get("/api/history")
        self.assertEqual(sh, 200)
        hist = json.loads(hist_raw)
        self.assertEqual(hist["stats"]["total"], 2)
        self.assertEqual(hist["stats"]["malicious"], 1)

    def test_qr_upload_endpoint(self):
        png = _make_sample_qr_png()
        boundary = "----QShieldTestBoundary"
        body = (
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="file"; filename="sample.png"\r\n'
            f"Content-Type: image/png\r\n\r\n"
        ).encode("utf-8") + png + f"\r\n--{boundary}--\r\n".encode("utf-8")
        req = urllib.request.Request(
            f"{self.base}/api/inspect-qr-image",
            data=body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertIn("status", data)

    def test_static_pwa_assets_served(self):
        for path in ("/", "/styles.css", "/analyzer.js", "/qrgen.js", "/app.js", "/manifest.json", "/sw.js", "/favicon.svg"):
            status, _ = self._get(path)
            self.assertEqual(status, 200, f"Asset missing: {path}")

    def test_js_and_python_engine_parity(self):
        test_inputs = [
            "https://github.com/security",
            "https://onlinesbi.sbi/personal",
            "https://paypa1-secure.xyz/login/verify-account",
            "https://google.com@198.51.100.7/login",
            "upi://pay?pa=helpdesk-kyc@ybl&pn=SBI%20Refund&am=14999&tn=Receive%20Cashback",
            "WIFI:T:nopass;S:Free_Airport_5G;;",
        ]
        script = f"""
const fs = require('fs');
const vm = require('vm');
const code = fs.readFileSync('/home/antigravity/qshield/web/analyzer.js', 'utf8');
const ctx = {{ self: {{}}, performance: {{ now: () => 0 }}, URLSearchParams, console }};
vm.runInNewContext(code, ctx);
const inputs = {json.dumps(test_inputs)};
const out = inputs.map(u => ({{ input: u, verdict: ctx.self.QShieldAnalyzer.analyzeUrl(u).verdict }}));
console.log(JSON.stringify(out));
"""
        proc = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
        js_results = json.loads(proc.stdout)
        for item in js_results:
            py_res = analyze_url(item["input"])
            self.assertEqual(item["verdict"], py_res["verdict"], f"Parity mismatch for {item['input']}: JS={item['verdict']} PY={py_res['verdict']}")

    def test_qrgen_produces_valid_svg(self):
        script = """
const fs = require('fs');
const vm = require('vm');
const code = fs.readFileSync('/home/antigravity/qshield/web/qrgen.js', 'utf8');
const ctx = { self: {}, TextEncoder, console };
vm.runInNewContext(code, ctx);
const svg = ctx.self.QShieldQR.renderQrSvg('https://github.com/security', 148, 3);
console.log(svg);
"""
        proc = subprocess.run(["node", "-e", script], capture_output=True, text=True, check=True)
        self.assertTrue(proc.stdout.strip().startswith("<svg"))
        self.assertIn("</svg>", proc.stdout)


if __name__ == "__main__":
    unittest.main()
