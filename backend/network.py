"""SSRF-guarded remote DNS, redirect chain, and TLS certificate inspector."""

from __future__ import annotations

import ipaddress
import socket
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlparse


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def is_public_ip(ip_str: str) -> bool:
    """Return True only if IP is globally routable (blocks SSRF targets)."""
    try:
        ip = ipaddress.ip_address(ip_str.strip("[]"))
    except ValueError:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def resolve_host(host: str) -> tuple[bool, list[str], str | None]:
    """Resolve host to IPs and check SSRF safety."""
    clean = host.strip("[]")
    if not clean:
        return False, [], "Empty hostname"
    try:
        infos = socket.getaddrinfo(clean, None, proto=socket.IPPROTO_TCP)
        ips = sorted({info[4][0] for info in infos})
        if not ips:
            return False, [], "No DNS records returned"
        return True, ips, None
    except socket.gaierror as exc:
        return False, [], f"DNS lookup failed: {exc}"
    except Exception as exc:
        return False, [], str(exc)


def inspect_tls(host: str, port: int = 443, timeout: float = 3.0) -> dict[str, Any]:
    """Inspect TLS certificate validity, issuer, and expiry."""
    clean = host.strip("[]")
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((clean, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=clean) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return {"checked": True, "valid": False, "error": "No peer certificate presented"}
                issuer_parts = dict(x[0] for x in cert.get("issuer", ()))
                issuer = issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "Unknown"
                not_after = cert.get("notAfter")
                days_remaining: int | None = None
                if not_after:
                    exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_remaining = (exp - datetime.now(timezone.utc)).days
                return {
                    "checked": True,
                    "valid": True,
                    "issuer": issuer,
                    "protocol": ssock.version(),
                    "days_remaining": days_remaining,
                    "error": None,
                }
    except ssl.SSLCertVerificationError as exc:
        return {"checked": True, "valid": False, "issuer": None, "error": f"Certificate verification failed: {exc.verify_message}"}
    except Exception as exc:
        return {"checked": True, "valid": False, "issuer": None, "error": str(exc)}


def perform_deep_network_check(url: str, max_hops: int = 6, timeout: float = 3.5) -> dict[str, Any]:
    """Safely resolve DNS, follow HTTP redirects (max 6 hops), and inspect TLS cert."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip()
    scheme = (parsed.scheme or "http").lower()
    if not host:
        return {"checked": False, "reason": "No hostname to inspect"}

    dns_ok, ips, dns_err = resolve_host(host)
    if not dns_ok:
        return {
            "checked": True,
            "dns_resolved": False,
            "resolved_ips": [],
            "dns_error": dns_err,
            "ssrf_blocked": False,
            "redirects": [],
            "final_url": url,
            "tls": {"checked": False},
        }

    # Strict SSRF guard: abort before making HTTP/TLS connections to internal IPs
    if not all(is_public_ip(ip) for ip in ips):
        return {
            "checked": True,
            "dns_resolved": True,
            "resolved_ips": ips,
            "ssrf_blocked": True,
            "note": "Remote HTTP/TLS probing skipped because destination resolves to a private/internal IP range.",
            "redirects": [],
            "final_url": url,
            "tls": {"checked": False},
        }

    opener = urllib.request.build_opener(_NoRedirectHandler())
    current = url
    redirects: list[dict[str, Any]] = []
    final_status: int | None = None

    for _ in range(max_hops):
        cur_parsed = urlparse(current)
        if cur_parsed.scheme not in ("http", "https"):
            break
        cur_host = cur_parsed.hostname or ""
        ok_hop, hop_ips, _ = resolve_host(cur_host)
        if not ok_hop or not all(is_public_ip(ip) for ip in hop_ips):
            redirects.append({"url": current, "status": "BLOCKED_INTERNAL_IP"})
            break

        req = urllib.request.Request(
            current,
            method="HEAD",
            headers={"User-Agent": "QShield-LinkScanner/1.0 (+security-check)"},
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                final_status = resp.status
                break
        except urllib.error.HTTPError as err:
            final_status = err.code
            if err.code in (301, 302, 303, 307, 308):
                loc = err.headers.get("Location")
                if not loc:
                    break
                nxt = urljoin(current, loc)
                redirects.append({"from": current, "to": nxt, "status": err.code})
                current = nxt
                continue
            break
        except Exception as exc:
            redirects.append({"url": current, "status": "UNREACHABLE", "error": str(exc)})
            break

    final_parsed = urlparse(current)
    tls_info: dict[str, Any] = {"checked": False}
    if final_parsed.scheme == "https" and final_parsed.hostname:
        tls_port = final_parsed.port or 443
        tls_info = inspect_tls(final_parsed.hostname, port=tls_port, timeout=timeout)

    return {
        "checked": True,
        "dns_resolved": True,
        "resolved_ips": ips,
        "ssrf_blocked": False,
        "http_status": final_status,
        "redirects": [r for r in redirects if "to" in r],
        "redirect_errors": [r for r in redirects if "to" not in r],
        "final_url": current,
        "tls": tls_info,
    }
