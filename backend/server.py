"""QShield FastAPI remote API server and mobile-first PWA host."""

from __future__ import annotations

import os
from collections import deque
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend import __version__
from backend.analyzer import SPEC_DATA, analyze_url
from backend.network import perform_deep_network_check
from backend.qr_inspector import inspect_qr_image_bytes

ROOT_DIR = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT_DIR / "web"

app = FastAPI(
    title="QShield Remote Cybersecurity API",
    description="QR fake (quishing) detector and real-time phishing link analysis engine for mobile browsers.",
    version=__version__,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Bounded in-memory audit log for history & dashboard stats
SCAN_HISTORY: deque[dict[str, Any]] = deque(maxlen=200)


class ScanRequest(BaseModel):
    input: str = Field(..., min_length=1, max_length=4096, description="URL or decoded QR payload")
    source: str = Field(default="web", max_length=64)
    deep_check: bool = Field(default=False, description="Run SSRF-safe DNS, redirect expansion, and TLS check")


class BatchScanRequest(BaseModel):
    inputs: list[str] = Field(..., min_length=1, max_length=25)
    source: str = Field(default="extension", max_length=64)


def _merge_network_signals(result: dict[str, Any], network: dict[str, Any]) -> dict[str, Any]:
    """Fold remote DNS, redirect chain, and TLS signals into the risk score."""
    extra_signals: list[dict[str, Any]] = []
    if network.get("checked") and not network.get("dns_resolved") and not network.get("ssrf_blocked"):
        extra_signals.append({
            "id": "DNS_UNRESOLVED",
            "severity": "medium",
            "weight": 18,
            "title": "Domain failed DNS lookup",
            "detail": network.get("dns_error") or "Host did not resolve to any IP address.",
        })

    redirects = network.get("redirects") or []
    if len(redirects) >= 3:
        extra_signals.append({
            "id": "MULTI_HOP_REDIRECT",
            "severity": "medium",
            "weight": 22,
            "title": f"Multi-hop redirect chain ({len(redirects)} hops)",
            "detail": f"Link bounced through {len(redirects)} URLs before landing on {network.get('final_url')}.",
        })

    final_url = network.get("final_url")
    if final_url and final_url != result.get("normalized_url") and redirects:
        final_res = analyze_url(final_url)
        result["final_url_analysis"] = {
            "url": final_url,
            "score": final_res["score"],
            "verdict": final_res["verdict"],
            "label": final_res["label"],
        }
        if final_res["score"] > result["score"]:
            extra_signals.append({
                "id": "REDIRECT_TO_MALICIOUS",
                "severity": "critical" if final_res["score"] >= 60 else "high",
                "weight": max(30, final_res["score"] - result["score"]),
                "title": "Redirects to higher-risk destination",
                "detail": f"Final URL '{final_url}' scored {final_res['score']}/100 ({final_res['verdict']}).",
            })

    tls = network.get("tls") or {}
    if tls.get("checked") and not tls.get("valid"):
        extra_signals.append({
            "id": "TLS_CERT_ERROR",
            "severity": "high",
            "weight": 28,
            "title": "TLS certificate invalid or untrusted",
            "detail": tls.get("error") or "HTTPS certificate could not be verified.",
        })

    if extra_signals:
        result["signals"] = sorted(result["signals"] + extra_signals, key=lambda x: x["weight"], reverse=True)
        new_score = min(100, sum(s["weight"] for s in result["signals"]))
        # Respect trusted allowlist only if TLS didn't fail
        if any(s["id"] == "TRUSTED_DOMAIN" for s in result["signals"]) and not any(s["id"] in ("TLS_CERT_ERROR", "REDIRECT_TO_MALICIOUS") for s in extra_signals):
            new_score = min(10, new_score)
        result["score"] = new_score
        if new_score >= 60:
            result["verdict"], result["label"] = "MALICIOUS", "Bad URL"
        elif new_score >= 25:
            result["verdict"], result["label"] = "SUSPICIOUS", "Caution"
        else:
            result["verdict"], result["label"] = "SAFE", "Good URL"

    result["network"] = network
    return result


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "QShield",
        "version": __version__,
        "scans_recorded": len(SCAN_HISTORY),
        "threat_intel_plugins": {
            "google_safe_browsing": bool(os.getenv("GOOGLE_SAFE_BROWSING_KEY")),
            "virustotal": bool(os.getenv("VIRUSTOTAL_API_KEY")),
        },
    }


@app.get("/api/spec")
def get_spec() -> dict[str, Any]:
    return SPEC_DATA


@app.post("/api/scan")
def scan(req: ScanRequest) -> dict[str, Any]:
    res = analyze_url(req.input)
    res["source"] = req.source
    if req.deep_check and res["payload_type"] == "URL":
        net = perform_deep_network_check(res["normalized_url"])
        res = _merge_network_signals(res, net)
    else:
        res["network"] = {"checked": False}

    # Record compact history entry
    SCAN_HISTORY.appendleft({
        "input": res["input"][:240],
        "payload_type": res["payload_type"],
        "score": res["score"],
        "verdict": res["verdict"],
        "label": res["label"],
        "source": req.source,
        "checked_at": res["checked_at"],
    })
    return res


@app.post("/api/scan-batch")
def scan_batch(req: BatchScanRequest) -> dict[str, Any]:
    results = []
    for item in req.inputs:
        r = analyze_url(item)
        results.append({
            "input": r["input"],
            "score": r["score"],
            "verdict": r["verdict"],
            "label": r["label"],
            "payload_type": r["payload_type"],
            "top_signal": r["signals"][0]["title"] if r["signals"] else None,
        })
    return {"count": len(results), "results": results}


@app.post("/api/inspect-qr-image")
async def inspect_qr_image(file: UploadFile = File(...)) -> dict[str, Any]:
    if not file.content_type or not file.content_type.startswith("image/"):
        raise HTTPException(status_code=400, detail="Upload a valid image file (PNG, JPG, WEBP).")
    data = await file.read()
    if len(data) > 10 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Image exceeds 10 MB limit.")
    try:
        return inspect_qr_image_bytes(data, filename=file.filename or "qr.png")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Could not analyze image: {exc}") from exc


@app.get("/api/history")
def get_history(verdict: str | None = Query(default=None), limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
    items = list(SCAN_HISTORY)
    if verdict and verdict.upper() in {"SAFE", "SUSPICIOUS", "MALICIOUS"}:
        items = [i for i in items if i["verdict"] == verdict.upper()]
    stats = {
        "total": len(SCAN_HISTORY),
        "safe": sum(1 for i in SCAN_HISTORY if i["verdict"] == "SAFE"),
        "suspicious": sum(1 for i in SCAN_HISTORY if i["verdict"] == "SUSPICIOUS"),
        "malicious": sum(1 for i in SCAN_HISTORY if i["verdict"] == "MALICIOUS"),
    }
    return {"stats": stats, "items": items[:limit]}


@app.delete("/api/history")
def clear_history() -> dict[str, str]:
    SCAN_HISTORY.clear()
    return {"status": "cleared"}


# Serve static mobile-first PWA assets
if WEB_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")


@app.get("/")
def index() -> FileResponse:
    index_path = WEB_DIR / "index.html"
    if not index_path.exists():
        return JSONResponse({"service": "QShield API", "status": "ok"}, status_code=200)
    return FileResponse(index_path)


@app.get("/{filename}")
def web_file(filename: str):
    allowed = {"styles.css", "analyzer.js", "qrgen.js", "app.js", "manifest.json", "sw.js", "favicon.svg"}
    if filename in allowed:
        target = WEB_DIR / filename
        if target.exists():
            return FileResponse(target)
    index_path = WEB_DIR / "index.html"
    if index_path.exists() and not filename.startswith("api/"):
        return FileResponse(index_path)
    raise HTTPException(status_code=404, detail="Not found")
