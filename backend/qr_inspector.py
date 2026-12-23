"""PIL-based QR code image visual tampering and sticker-overlay inspector."""

from __future__ import annotations

import io
from typing import Any

from PIL import Image, ImageStat


def inspect_qr_image_bytes(image_bytes: bytes, filename: str = "upload.png") -> dict[str, Any]:
    """Analyze an uploaded QR image for contrast, quiet zone, and sticker-overlay anomalies."""
    img = Image.open(io.BytesIO(image_bytes))
    orig_w, orig_h = img.size
    fmt = img.format or "UNKNOWN"

    # Resize down for fast deterministic analysis while preserving aspect ratio
    gray = img.convert("L")
    max_dim = 512
    if max(orig_w, orig_h) > max_dim:
        scale = max_dim / max(orig_w, orig_h)
        gray = gray.resize((max(32, int(orig_w * scale)), max(32, int(orig_h * scale))))

    w, h = gray.size
    pixels = list(gray.get_flattened_data()) if hasattr(gray, "get_flattened_data") else list(gray.getdata())
    stat = ImageStat.Stat(gray)
    mean_lum = stat.mean[0]
    std_lum = stat.stddev[0]

    # Simple adaptive threshold using mean
    threshold = min(190, max(70, mean_lum))
    dark_mask = [1 if p < threshold else 0 for p in pixels]

    # Bounding box of dark modules
    min_x, min_y, max_x, max_y = w, h, 0, 0
    dark_count = 0
    for y in range(h):
        row_off = y * w
        for x in range(w):
            if dark_mask[row_off + x]:
                dark_count += 1
                if x < min_x:
                    min_x = x
                if x > max_x:
                    max_x = x
                if y < min_y:
                    min_y = y
                if y > max_y:
                    max_y = y

    signals: list[dict[str, Any]] = []
    if dark_count < (w * h * 0.02):
        return {
            "filename": filename,
            "dimensions": f"{orig_w}x{orig_h}",
            "format": fmt,
            "tamper_score": 0,
            "status": "NO_QR_PATTERN",
            "summary": "Image appears mostly blank or low-contrast; no strong QR module structure found.",
            "metrics": {"contrast_stddev": round(std_lum, 1), "dark_ratio": round(dark_count / max(1, w * h), 3)},
            "signals": [],
        }

    box_w = max(1, max_x - min_x + 1)
    box_h = max(1, max_y - min_y + 1)
    aspect_ratio = box_w / box_h

    # 1. Quiet zone margin check
    margins = [min_x, min_y, w - 1 - max_x, h - 1 - max_y]
    min_margin_ratio = min(margins) / max(1, min(box_w, box_h))
    if min_margin_ratio < 0.03:
        signals.append({
            "id": "QR_CLIPPED_QUIET_ZONE",
            "severity": "medium",
            "weight": 18,
            "title": "Clipped or missing quiet zone",
            "detail": "QR dark modules touch the image edge. Overlaid stickers or cropped fakes often lose clean white margins.",
        })

    # 2. Contrast & photocopy/screen-recapture check
    if std_lum < 42:
        signals.append({
            "id": "QR_LOW_CONTRAST",
            "severity": "low",
            "weight": 14,
            "title": "Low foreground/background contrast",
            "detail": f"Luminance stddev is {std_lum:.1f}; degraded prints or tampered re-captures reduce authenticity clarity.",
        })

    # 3. Aspect ratio skew check
    if aspect_ratio > 1.35 or aspect_ratio < 0.74:
        signals.append({
            "id": "QR_SKEWED_GEOMETRY",
            "severity": "medium",
            "weight": 16,
            "title": "Skewed or non-square QR region",
            "detail": f"Detected dark region aspect ratio is {aspect_ratio:.2f}. Extra border elements or pasted overlays may surround the code.",
        })

    # 4. Outer border seam check (sticker overlay heuristic)
    # Inspect mean row/col luminance transition immediately around bounding box
    edge_jumps = 0
    if min_y >= 6 and max_y < h - 6 and min_x >= 6 and max_x < w - 6:
        for offset in (2, 4):
            top_ring = sum(pixels[(min_y - offset) * w + x] for x in range(min_x, max_x + 1)) / box_w
            outer_top = sum(pixels[(min_y - offset - 2) * w + x] for x in range(min_x, max_x + 1)) / box_w
            if abs(top_ring - outer_top) > 38:
                edge_jumps += 1
            bot_ring = sum(pixels[(max_y + offset) * w + x] for x in range(min_x, max_x + 1)) / box_w
            outer_bot = sum(pixels[(max_y + offset + 2) * w + x] for x in range(min_x, max_x + 1)) / box_w
            if abs(bot_ring - outer_bot) > 38:
                edge_jumps += 1
        if edge_jumps >= 2:
            signals.append({
                "id": "QR_TAMPER_INDICATOR",
                "severity": "high",
                "weight": 26,
                "title": "Sharp outer border / possible sticker seam",
                "detail": "Detected abrupt luminance transitions framing the QR code, which can indicate a fake sticker pasted over an original code.",
            })

    # 5. Quadrant density balance check
    mid_x = min_x + box_w // 2
    mid_y = min_y + box_h // 2
    quad_densities = []
    for (x0, x1, y0, y1) in [
        (min_x, mid_x, min_y, mid_y),
        (mid_x, max_x + 1, min_y, mid_y),
        (min_x, mid_x, mid_y, max_y + 1),
        (mid_x, max_x + 1, mid_y, max_y + 1),
    ]:
        area = max(1, (x1 - x0) * (y1 - y0))
        d = sum(dark_mask[y * w + x] for y in range(y0, y1) for x in range(x0, x1))
        quad_densities.append(d / area)

    spread = max(quad_densities) - min(quad_densities)
    if spread > 0.28:
        signals.append({
            "id": "QR_UNEVEN_DENSITY",
            "severity": "medium",
            "weight": 18,
            "title": "Uneven quadrant density",
            "detail": f"Module density differs by {spread:.2f} across quadrants, suggesting partial occlusion, logo tampering, or overlay.",
        })

    # 6. Resolution sanity check
    if min(orig_w, orig_h) < 120:
        signals.append({
            "id": "QR_LOW_RESOLUTION",
            "severity": "low",
            "weight": 10,
            "title": "Low-resolution image",
            "detail": f"Image is {orig_w}x{orig_h}px; subtle tampering or altered characters may be obscured.",
        })

    tamper_score = min(100, sum(s["weight"] for s in signals))
    status = "TAMPER_SUSPECTED" if tamper_score >= 35 else ("CAUTION" if tamper_score >= 16 else "CLEAN")
    if status == "TAMPER_SUSPECTED":
        summary = "Possible physical/digital QR overlay or distortion detected. Verify the decoded link carefully."
    elif status == "CAUTION":
        summary = "Minor image quality or border anomalies detected. Inspect the decoded destination before trusting."
    else:
        summary = "No strong visual tampering seams or distortion detected. Always verify the decoded URL/UPI ID."

    return {
        "filename": filename,
        "dimensions": f"{orig_w}x{orig_h}",
        "format": fmt,
        "tamper_score": tamper_score,
        "status": status,
        "summary": summary,
        "metrics": {
            "contrast_stddev": round(std_lum, 1),
            "dark_ratio": round(dark_count / max(1, w * h), 3),
            "aspect_ratio": round(aspect_ratio, 2),
            "min_margin_ratio": round(min_margin_ratio, 3),
            "quadrant_spread": round(spread, 3),
        },
        "signals": signals,
    }
