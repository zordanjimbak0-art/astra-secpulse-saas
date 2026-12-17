"""
ASTRA SecPulse SaaS v1.0 - Core Defensive Security & Triage Engine
Strictly Passive, Non-Intrusive, Anti-SSRF Hardened, Zero-Dependency Python 3.12.
"""
from __future__ import annotations

import base64
import datetime
import fnmatch
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


def extract_clean_hostname(raw_input: str) -> str:
    """Parse and syntactically validate public hostname without making any DNS/network request."""
    cleaned = (raw_input or "").strip().lower()
    if not cleaned:
        raise ValueError("Masukkan nama domain terlebih dahulu (contoh: example.com).")
    if "://" in cleaned:
        parsed = urllib.parse.urlparse(cleaned)
        host = parsed.hostname or ""
    else:
        host = cleaned.split("/")[0].split(":")[0]

    host = host.strip(".")
    if not host or not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", host):
        raise ValueError(f"Format domain tidak valid: '{raw_input}'. Gunakan domain publik seperti example.com.")

    if host in {"localhost", "localdomain"} or host.endswith((".local", ".internal", ".lan")):
        raise ValueError("Domain internal/lokal diblokir oleh proteksi Anti-SSRF.")
    return host


def normalize_and_validate_domain(raw_input: str) -> str:
    """Validate public hostname and block private/loopback/reserved IPs (SSRF defense)."""
    host = extract_clean_hostname(raw_input)

    try:
        addr_infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f"Domain '{host}' tidak dapat di-resolve di DNS publik ({exc}).") from exc

    resolved_ips = set()
    for info in addr_infos:
        ip_str = info[4][0]
        ip_obj = ipaddress.ip_address(ip_str)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ValueError(f"Proteksi Anti-SSRF menolak resolusi ke alamat privat/internal ({ip_str}).")
        resolved_ips.add(ip_str)

    if not resolved_ips:
        raise ValueError(f"Tidak ada alamat IP publik valid untuk '{host}'.")
    return host


def _verified_ssl_context() -> ssl.SSLContext:
    """Strict verified TLS context using certifi CA bundle when installed (fixes Windows OpenSSL chain gaps)."""
    try:
        import certifi  # type: ignore
        return ssl.create_default_context(cafile=certifi.where())
    except Exception:
        return ssl.create_default_context()


def _query_doh_txt(name: str) -> list[str]:
    """Passive DNS TXT lookup over Cloudflare DoH (fast, non-blocking)."""
    url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(name)}&type=TXT"
    req = urllib.request.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "SecPulse-PassiveAuditor/1.0"})
    try:
        with urllib.request.urlopen(req, context=_verified_ssl_context(), timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            answers = data.get("Answer") or []
            return [str(a.get("data", "")).strip('"') for a in answers if a.get("type") == 16]
    except Exception:
        return []


def _inspect_tls(host: str) -> dict[str, Any]:
    """Passive TLS handshake metadata inspection."""
    ctx = _verified_ssl_context()
    try:
        with socket.create_connection((host, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version() or "Unknown"
                not_after = cert.get("notAfter", "")
                days_left = None
                if not_after:
                    exp_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=datetime.timezone.utc)
                    now_dt = datetime.datetime.now(datetime.timezone.utc)
                    days_left = (exp_dt - now_dt).days
                issuer_parts = dict(x[0] for x in cert.get("issuer", []))
                return {
                    "ok": True,
                    "protocol": version,
                    "cipher": cipher[0] if cipher else "Unknown",
                    "issuer": issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "CA Verified",
                    "days_remaining": days_left,
                }
    except Exception as exc:
        return {"ok": False, "error": str(exc), "protocol": "FAILED", "cipher": "-", "issuer": "-", "days_remaining": 0}


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Anti-SSRF Redirect Handler: validates every 30x redirect hop against private/loopback IPs."""

    def __init__(self, max_hops: int = 5) -> None:
        super().__init__()
        self.hops = 0
        self.max_hops = max_hops

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.hops += 1
        if self.hops > self.max_hops:
            raise urllib.error.HTTPError(newurl, code, "Terlalu banyak HTTP redirect (maksimum 5 hop).", headers, fp)
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme not in ("https", "http"):
            raise ValueError(f"Proteksi Anti-SSRF menolak skema redirect tidak aman: '{parsed.scheme}'")
        normalize_and_validate_domain(parsed.hostname or "")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _safe_open(req: urllib.request.Request, timeout: float = 8.0):
    opener = urllib.request.build_opener(
        _SafeRedirectHandler(max_hops=5),
        urllib.request.HTTPSHandler(context=_verified_ssl_context()),
    )
    return opener.open(req, timeout=timeout)


def audit_domain_posture(raw_domain: str, authorized: bool) -> dict[str, Any]:
    """Run strictly passive 10-point defensive security posture grading on a public domain."""
    if not authorized:
        raise ValueError("Wajib mencentang pernyataan otorisasi pemilik domain / cakupan VDP resmi sebelum audit.")

    t0 = time.perf_counter()
    host = normalize_and_validate_domain(raw_domain)
    tls_info = _inspect_tls(host)

    headers_map: dict[str, str] = {}
    set_cookies: list[str] = []
    http_status = 0
    final_url = f"https://{host}/"

    req = urllib.request.Request(
        final_url,
        method="GET",
        headers={
            "User-Agent": "ASTRA-SecPulse-PostureAuditor/1.1 (+Passive-Header-Compliance)",
            "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
        },
    )
    try:
        with _safe_open(req, timeout=8) as resp:
            http_status = resp.status
            final_url = resp.url
            for k, v in resp.headers.items():
                kl = k.lower()
                if kl == "set-cookie":
                    set_cookies.append(v)
                else:
                    headers_map[kl] = v
    except urllib.error.HTTPError as err:
        http_status = err.code
        for k, v in err.headers.items():
            kl = k.lower()
            if kl == "set-cookie":
                set_cookies.append(v)
            else:
                headers_map[kl] = v
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"Gagal membaca header HTTPS dari {host}: {exc}") from exc

    # Passive security.txt check (RFC 9116)
    has_security_txt = False
    try:
        sec_req = urllib.request.Request(
            f"https://{host}/.well-known/security.txt",
            method="GET",
            headers={"User-Agent": "ASTRA-SecPulse-PostureAuditor/1.1"},
        )
        with _safe_open(sec_req, timeout=4) as sresp:
            body_preview = sresp.read(1024).decode("utf-8", errors="replace")
            if sresp.status == 200 and "contact:" in body_preview.lower():
                has_security_txt = True
    except Exception:
        has_security_txt = False

    # Passive DNS SPF & DMARC checks
    spf_records = [t for t in _query_doh_txt(host) if "v=spf1" in t.lower()]
    dmarc_records = [t for t in _query_doh_txt(f"_dmarc.{host}") if "v=dmarc1" in t.lower()]

    checks: list[dict[str, Any]] = []
    score = 0

    def add_check(cid: str, name: str, passed: bool, points: int, max_pts: int, severity: str, detail: str, fix: str) -> None:
        nonlocal score
        earned = points if passed else 0
        score += earned
        checks.append({
            "id": cid,
            "name": name,
            "passed": passed,
            "points": earned,
            "max_points": max_pts,
            "severity": "PASS" if passed else severity,
            "detail": detail,
            "fix": fix,
        })

    # 1. TLS (15 pts)
    tls_good = bool(tls_info["ok"] and (tls_info["days_remaining"] or 0) > 14 and tls_info["protocol"] in ("TLSv1.3", "TLSv1.2"))
    add_check(
        "CHK-TLS",
        "Konfigurasi Sertifikat SSL/TLS",
        tls_good,
        15,
        15,
        "HIGH",
        f"{tls_info['protocol']} ({tls_info['cipher']}) | Issuer: {tls_info['issuer']} | Sisa: {tls_info['days_remaining']} hari"
        if tls_info["ok"]
        else f"TLS gagal: {tls_info.get('error')}",
        "Aktifkan TLSv1.2/TLSv1.3 dan perbarui sertifikat otomatis (Let's Encrypt / Cloudflare Universal SSL).",
    )

    # 2. HSTS (15 pts)
    hsts = headers_map.get("strict-transport-security", "")
    hsts_ok = "max-age=" in hsts.lower() and not hsts.lower().startswith("max-age=0")
    add_check(
        "CHK-HSTS",
        "Strict-Transport-Security (HSTS)",
        hsts_ok,
        15,
        15,
        "MEDIUM",
        f"Ditemukan: {hsts}" if hsts else "Header HSTS tidak ditemukan (rentan SSL stripping / HTTP downgrade).",
        "Tambahkan header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
    )

    # 3. CSP (15 pts)
    csp = headers_map.get("content-security-policy", "")
    csp_strict = bool(csp) and ("unsafe-eval" not in csp.lower())
    if csp and not csp_strict:
        score += 8
        checks.append({
            "id": "CHK-CSP",
            "name": "Content-Security-Policy (Anti-XSS)",
            "passed": False,
            "points": 8,
            "max_points": 15,
            "severity": "LOW",
            "detail": "CSP aktif namun masih mengizinkan 'unsafe-eval' yang memperlemah mitigasi DOM XSS.",
            "fix": "Ganti 'unsafe-eval' dan 'unsafe-inline' dengan CSP berbasis nonce/hash ketat.",
        })
    else:
        add_check(
            "CHK-CSP",
            "Content-Security-Policy (Anti-XSS)",
            bool(csp),
            15,
            15,
            "MEDIUM",
            f"CSP aktif ({len(csp)} karakter)." if csp else "Tidak ada header Content-Security-Policy.",
            "Pasang Content-Security-Policy minimal: default-src 'self'; frame-ancestors 'self'; object-src 'none';",
        )

    # 4. Clickjacking (10 pts)
    xfo = headers_map.get("x-frame-options", "")
    has_frame_guard = bool(xfo) or ("frame-ancestors" in csp.lower())
    add_check(
        "CHK-XFO",
        "Anti-Clickjacking (X-Frame-Options / frame-ancestors)",
        has_frame_guard,
        10,
        10,
        "MEDIUM",
        f"Proteksi aktif ({xfo or 'CSP frame-ancestors'})." if has_frame_guard else "Halaman dapat di-embed ke dalam <iframe> situs pihak ketiga.",
        "Tambahkan X-Frame-Options: SAMEORIGIN atau direktif CSP frame-ancestors 'self'.",
    )

    # 5. X-Content-Type-Options (10 pts)
    xcto = headers_map.get("x-content-type-options", "")
    add_check(
        "CHK-XCTO",
        "X-Content-Type-Options (Anti-MIME Sniffing)",
        xcto.lower().strip() == "nosniff",
        10,
        10,
        "LOW",
        f"Header: {xcto}" if xcto else "Header X-Content-Type-Options: nosniff absen.",
        "Tambahkan X-Content-Type-Options: nosniff pada semua respons HTTP.",
    )

    # 6. Referrer & Permissions Policy (10 pts)
    refp = headers_map.get("referrer-policy", "")
    permp = headers_map.get("permissions-policy", "")
    both_priv = bool(refp and permp)
    if (refp or permp) and not both_priv:
        score += 5
        checks.append({
            "id": "CHK-PRIV",
            "name": "Referrer-Policy & Permissions-Policy",
            "passed": False,
            "points": 5,
            "max_points": 10,
            "severity": "LOW",
            "detail": f"Parsial — Referrer-Policy: '{refp or 'absen'}' | Permissions-Policy: '{permp or 'absen'}'",
            "fix": "Lengkapi keduanya: Referrer-Policy: strict-origin-when-cross-origin & Permissions-Policy: camera=(), microphone=(), geolocation=()",
        })
    else:
        add_check(
            "CHK-PRIV",
            "Referrer-Policy & Permissions-Policy",
            both_priv,
            10,
            10,
            "LOW",
            "Kedua header pembatas privasi browser aktif." if both_priv else "Referrer-Policy dan Permissions-Policy belum dikonfigurasi.",
            "Tambahkan Referrer-Policy: strict-origin-when-cross-origin & Permissions-Policy: camera=(), microphone=()",
        )

    # 7. CORS Hygiene (10 pts)
    acao = headers_map.get("access-control-allow-origin", "")
    acac = headers_map.get("access-control-allow-credentials", "").lower()
    cors_bad = (acao == "*" and acac == "true")
    add_check(
        "CHK-CORS",
        "Kebijakan Cross-Origin Resource Sharing (CORS)",
        not cors_bad,
        10,
        10,
        "HIGH",
        f"ACAO: '{acao or 'restricted (default same-origin)'}' | Credentials: '{acac or 'false'}'",
        "Jangan pernah menggabungkan Access-Control-Allow-Origin dinamis/wildcard dengan Access-Control-Allow-Credentials: true.",
    )

    # 8. Cookie Security Hygiene (5 pts)
    if not set_cookies:
        cookie_ok = True
        cookie_msg = "Tidak ada session cookie yang bocor pada halaman publik awal."
    else:
        insecure = [c.split(";")[0] for c in set_cookies if ("secure" not in c.lower() or "httponly" not in c.lower())]
        cookie_ok = len(insecure) == 0
        cookie_msg = "Seluruh Set-Cookie memiliki atribut Secure & HttpOnly." if cookie_ok else f"{len(insecure)} cookie belum memiliki flag Secure/HttpOnly lengkap."
    add_check(
        "CHK-COOKIE",
        "Keamanan Atribut Cookie (HttpOnly & Secure)",
        cookie_ok,
        5,
        5,
        "MEDIUM",
        cookie_msg,
        "Pastikan setiap session cookie menggunakan atribut: HttpOnly; Secure; SameSite=Lax (atau Strict).",
    )

    # 9. Email Anti-Spoofing SPF + DMARC (5 pts)
    dns_ok = bool(spf_records and dmarc_records)
    add_check(
        "CHK-EMAIL",
        "Proteksi Anti-Phishing Email Domain (SPF & DMARC)",
        dns_ok,
        5,
        5,
        "MEDIUM",
        f"SPF: {'Ada' if spf_records else 'Absen'} | DMARC: {'Ada' if dmarc_records else 'Absen'}",
        "Publikasikan TXT record SPF (v=spf1 ... -all) dan _dmarc (v=DMARC1; p=quarantine/reject;) di DNS domain.",
    )

    # 10. Server Banner Hygiene & RFC 9116 security.txt (5 pts)
    srv = headers_map.get("server", "")
    xpb = headers_map.get("x-powered-by", "")
    version_leak = bool(re.search(r"\d+\.\d+", srv + " " + xpb))
    hygiene_ok = (not version_leak) and has_security_txt
    if (not version_leak) and (not has_security_txt):
        score += 3
        checks.append({
            "id": "CHK-META",
            "name": "Server Version Hygiene & RFC 9116 security.txt",
            "passed": False,
            "points": 3,
            "max_points": 5,
            "severity": "INFO",
            "detail": f"Server header bersih dari nomor versi ('{srv or '-'}'), namun /.well-known/security.txt belum tersedia.",
            "fix": "Sediakan /.well-known/security.txt berisi kontak CSIRT resmi agar peneliti keamanan mudah melapor.",
        })
    else:
        add_check(
            "CHK-META",
            "Server Version Hygiene & RFC 9116 security.txt",
            hygiene_ok,
            5,
            5,
            "LOW",
            f"Server='{srv or '-'}', X-Powered-By='{xpb or '-'}', security.txt={'Tersedia' if has_security_txt else 'Tidak Ada'}",
            "Matikan server_tokens off; (Nginx) / ServerTokens Prod (Apache), hapus X-Powered-By, dan pasang /.well-known/security.txt.",
        )

    score = max(0, min(100, score))
    if score >= 92:
        grade = "A+"
    elif score >= 82:
        grade = "A"
    elif score >= 70:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 40:
        grade = "D"
    else:
        grade = "F"

    nginx_fix = (
        "# Rekomendasi Konfigurasi Hardening Nginx (Auto-Generated oleh ASTRA SecPulse)\n"
        "server_tokens off;\n"
        'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;\n'
        'add_header X-Frame-Options "SAMEORIGIN" always;\n'
        'add_header X-Content-Type-Options "nosniff" always;\n'
        'add_header Referrer-Policy "strict-origin-when-cross-origin" always;\n'
        'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;\n'
        "add_header Content-Security-Policy \"default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'self';\" always;"
    )
    express_fix = (
        "// Rekomendasi Node.js Express Hardening (npm install helmet express-rate-limit)\n"
        "const helmet = require('helmet');\n"
        "app.disable('x-powered-by');\n"
        "app.use(helmet({\n"
        "  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },\n"
        "  frameguard: { action: 'sameorigin' },\n"
        "  referrerPolicy: { policy: 'strict-origin-when-cross-origin' }\n"
        "}));"
    )

    elapsed_ms = round((time.perf_counter() - t0) * 1000)
    audited_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    md_lines = [
        f"# ASTRA SecPulse — Defensive Domain Posture Report ({host})",
        f"- **Waktu Audit:** {audited_at} ({elapsed_ms} ms)",
        f"- **Skor / Grade:** **{score}/100 ({grade})** | HTTP `{http_status}`",
        f"- **TLS:** {tls_info.get('protocol')} ({tls_info.get('cipher')}) | Issuer: {tls_info.get('issuer')} | Sisa: {tls_info.get('days_remaining')} hari",
        "",
        "## Rincian Kontrol Pertahanan",
    ]
    for c in checks:
        mark = "PASS" if c["passed"] else f"FAIL ({c['severity']})"
        md_lines.append(f"- **[{mark}] {c['name']}** ({c['points']}/{c['max_points']} pts): {c['detail']}")
        if not c["passed"]:
            md_lines.append(f"  - *Rekomendasi:* {c['fix']}")
    md_lines += ["", "## Rekomendasi Hardening Nginx", "```nginx", nginx_fix, "```"]

    return {
        "domain": host,
        "final_url": final_url,
        "http_status": http_status,
        "score": score,
        "grade": grade,
        "elapsed_ms": elapsed_ms,
        "tls": tls_info,
        "checks": checks,
        "remediation": {
            "nginx": nginx_fix,
            "express": express_fix,
        },
        "report_markdown": "\n".join(md_lines),
        "audited_at": audited_at,
    }


def _decode_jwt_offline(token: str) -> dict[str, Any] | None:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    try:
        def b64d(seg: str) -> dict[str, Any]:
            padded = seg + "=" * (-len(seg) % 4)
            return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8", errors="replace"))
        hdr = b64d(parts[0])
        pay = b64d(parts[1])
        issues = []
        if str(hdr.get("alg", "")).lower() == "none":
            issues.append("CRITICAL: Algoritma JWT 'none' mengizinkan pemalsuan tanda tangan penuh!")
        iat = pay.get("iat")
        exp = pay.get("exp")
        ttl_hours = None
        if isinstance(iat, (int, float)) and isinstance(exp, (int, float)):
            ttl_hours = round((exp - iat) / 3600, 1)
            if ttl_hours > 24:
                issues.append(f"MEDIUM: Masa berlaku token terlalu panjang ({ttl_hours} jam / {round(ttl_hours/24, 1)} hari). Standar aman <= 24 jam.")
        elif exp is None:
            issues.append("HIGH: Klaim 'exp' (kedaluwarsa) tidak ada — token hidup selamanya!")

        sensitive_keys = [k for k in pay.keys() if re.search(r"nik|nisn|pass|secret|pin|ssn|ktp|credit", k, re.I)]
        if sensitive_keys:
            issues.append(f"HIGH: Data sensitif disimpan dalam klaim JWT tidak terenkripsi: {', '.join(sensitive_keys)}")

        return {"header": hdr, "payload_keys": list(pay.keys()), "ttl_hours": ttl_hours, "issues": issues}
    except Exception:
        return None


def lint_static_code(code: str, jwt_input: str = "") -> dict[str, Any]:
    """100% offline static security analysis for JS/HTML/Backend code snippets + JWT hygiene."""
    src = code or ""
    findings: list[dict[str, str]] = []

    rules = [
        (
            "LINT-RECAPTCHA-TEST",
            "HIGH",
            r"6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI",
            "Google Official Test reCAPTCHA Key Terdeteksi di Kode Produksi",
            "Sitekey demo resmi Google ini selalu meloloskan verifikasi (success: true) untuk bot apa pun. Segera ganti dengan kunci produksi.",
        ),
        (
            "LINT-EMPTY-CSRF",
            "HIGH",
            r'name=["\']csrf[_-]?token["\'][^>]*value=["\']\s*["\']',
            "Field CSRF Token Bernilai Kosong (Empty CSRF Protection)",
            "Input csrf_token kosong menandakan proteksi CSRF belum aktif di sisi server. Gunakan Flask-WTF / Django CSRF / csurf.",
        ),
        (
            "LINT-LOCALSTORAGE-TOKEN",
            "MEDIUM",
            r"(?:localStorage|sessionStorage)\.(?:setItem|getItem)\(\s*['\"](?:token|jwt|access_token|auth)['\"]",
            "Penyimpanan JWT / Access Token di Web Storage Browser",
            "Token di localStorage dapat dicuri langsung jika ada satu celah XSS. Pindahkan sesi ke Cookie ber-flag HttpOnly; Secure; SameSite=Strict.",
        ),
        (
            "LINT-DOM-XSS",
            "MEDIUM",
            r"(?:\.innerHTML\s*=|v-html\s*=|dangerouslySetInnerHTML|\beval\s*\()",
            "Penggunaan Sink Berisiko DOM XSS (innerHTML / v-html / eval)",
            "Pastikan seluruh konten HTML dinamis disanitasi menggunakan DOMPurify sebelum dirender, atau gunakan textContent.",
        ),
        (
            "LINT-CORS-CRED",
            "HIGH",
            r"Access-Control-Allow-Credentials['\"\s:]+true",
            "Konfigurasi Access-Control-Allow-Credentials: true Terdeteksi",
            "Pastikan Access-Control-Allow-Origin dikunci ke allowlist domain eksplisit (bukan pantulan header Origin peminta).",
        ),
        (
            "LINT-INTERNAL-URL",
            "LOW",
            r"https?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+)(?::\d+)?/[a-zA-Z0-9_/-]+",
            "Eksposur Endpoint Microservice / Localhost Internal di Kode Klien",
            "Bersihkan URL layanan internal dari bundle frontend produksi dan gunakan environment variable server-side.",
        ),
        (
            "LINT-SECRET-KEY",
            "CRITICAL",
            r"(?:BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY|sk_live_[0-9a-zA-Z]{16,}|AIza[0-9A-Za-z\-_]{35}|ghp_[0-9a-zA-Z]{30,})",
            "Indikasi Hardcoded Secret / API Key / Private Key",
            "Cabut (revoke) kredensial segera dan pindahkan ke secret manager / file .env yang tidak masuk ke repositori publik.",
        ),
        (
            "LINT-SQLI-CONCAT",
            "CRITICAL",
            r"(?:SELECT|UPDATE|DELETE|INSERT)\s+.*?(?:\$\{|['\"]\s*\+\s*[a-zA-Z_])",
            "Interpolasi String Langsung pada Query SQL (Risiko SQL Injection)",
            "Gunakan Parameterized Queries / Prepared Statements (`?` atau `$1`) — jangan menggabungkan input pengguna ke string SQL.",
        ),
        (
            "LINT-CLIENT-ID-BODY",
            "MEDIUM",
            r"['\"](?:id_mahasiswa|user_id|owner_id|role_id|account_id)['\"]\s*:",
            "Pengiriman Identifier Pengguna / Role Melalui Payload Klien",
            "Pastikan backend memvalidasi kepemilikan objek (BOLA/RBAC) berdasarkan identitas klaim token sesi server, bukan mempercayai ID dari body JSON.",
        ),
    ]

    for rid, sev, pattern, title, advice in rules:
        matches = list(re.finditer(pattern, src, re.IGNORECASE))
        if matches:
            sample = matches[0].group(0)[:90]
            findings.append({
                "id": rid,
                "severity": sev,
                "count": len(matches),
                "title": title,
                "evidence": sample,
                "remediation": advice,
            })

    # Escalate if both localStorage token AND DOM XSS sink exist together
    ids_found = {f["id"] for f in findings}
    if "LINT-LOCALSTORAGE-TOKEN" in ids_found and "LINT-DOM-XSS" in ids_found:
        findings.insert(0, {
            "id": "LINT-CHAIN-ATO",
            "severity": "HIGH",
            "count": 1,
            "title": "Rantai Berbahaya: JWT di localStorage + Sink DOM XSS (Account Takeover Chain)",
            "evidence": "Kombinasi localStorage token + innerHTML/v-html dalam satu aplikasi",
            "remediation": "Satu celah XSS pada sink tersebut langsung membocorkan token sesi penuh. Wajib migrasi ke HttpOnly Cookie + DOMPurify.",
        })

    jwt_report = _decode_jwt_offline(jwt_input) if jwt_input.strip() else None
    return {
        "total_findings": len(findings),
        "findings": findings,
        "jwt_analysis": jwt_report,
        "scanned_chars": len(src),
    }


def calculate_cvss31(metrics: dict[str, str]) -> dict[str, Any]:
    """Exact FIRST.org CVSS v3.1 Base Score mathematical specification."""
    av_w = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
    ac_w = {"L": 0.77, "H": 0.44}
    ui_w = {"N": 0.85, "R": 0.62}
    cia_w = {"N": 0.0, "L": 0.22, "H": 0.56}

    av = metrics.get("AV", "N")
    ac = metrics.get("AC", "L")
    pr = metrics.get("PR", "N")
    ui = metrics.get("UI", "N")
    sc = metrics.get("S", "U")
    c = metrics.get("C", "H")
    i = metrics.get("I", "N")
    a = metrics.get("A", "N")

    pr_u = {"N": 0.85, "L": 0.62, "H": 0.27}
    pr_c = {"N": 0.85, "L": 0.68, "H": 0.50}
    pr_val = (pr_c if sc == "C" else pr_u).get(pr, 0.85)

    iss = 1.0 - ((1.0 - cia_w.get(c, 0.0)) * (1.0 - cia_w.get(i, 0.0)) * (1.0 - cia_w.get(a, 0.0)))
    if sc == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    exploitability = 8.22 * av_w.get(av, 0.85) * ac_w.get(ac, 0.77) * pr_val * ui_w.get(ui, 0.85)

    if impact <= 0:
        base_score = 0.0
    else:
        raw = (impact + exploitability) if sc == "U" else 1.08 * (impact + exploitability)
        capped = min(raw, 10.0)
        # Official CVSS v3.1 Roundup: smallest number >= x with 1 decimal place
        base_score = math.ceil(round(capped * 100000) / 10000.0) / 10.0

    if base_score == 0.0:
        severity = "NONE"
    elif base_score <= 3.9:
        severity = "LOW"
    elif base_score <= 6.9:
        severity = "MEDIUM"
    elif base_score <= 8.9:
        severity = "HIGH"
    else:
        severity = "CRITICAL"

    vector = f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{sc}/C:{c}/I:{i}/A:{a}"
    return {"score": base_score, "severity": severity, "vector": vector}


def evaluate_triage_gate(payload: dict[str, Any]) -> dict[str, Any]:
    """7-Question Bug Bounty Anti-N/A Gate + Standardized Markdown Report Builder."""
    title = (payload.get("title") or "Untitled Finding").strip()
    target = (payload.get("target") or "example.com").strip()
    endpoint = (payload.get("endpoint") or "/api/v1/resource").strip()
    vuln_type = (payload.get("vuln_type") or "other").strip().lower()
    summary = (payload.get("summary") or "").strip()
    remediation = (payload.get("remediation") or "Terapkan validasi otorisasi server-side (RBAC/BOLA) dan sanitasi output.").strip()
    template_mode = (payload.get("template") or "hackerone").strip().lower()
    gates = payload.get("gates") or {}
    cvss = calculate_cvss31(payload.get("cvss") or {})

    combined_text = f"{title} {vuln_type} {summary}".lower()
    kill_reasons: list[str] = []
    warnings: list[str] = []

    # Hard lessons from real HackerOne triage rejections
    if vuln_type == "rate_limit_only" or ("rate limit" in combined_text and not gates.get("q6_real_impact")):
        kill_reasons.append("TRAP TERDETEKSI: 'No Rate Limiting' tanpa bukti kompromi akun nyata hampir selalu ditutup Informative/N/A pada triage bug bounty.")
    if vuln_type == "cors_no_cred" or ("cors" in combined_text and "allow-credentials: false" in combined_text):
        kill_reasons.append("TRAP TERDETEKSI: Refleksi CORS tanpa 'Access-Control-Allow-Credentials: true' atau pada data publik adalah kelas N/A universal.")
    if vuln_type == "public_key_design" or "sentry dsn" in combined_text:
        kill_reasons.append("TRAP TERDETEKSI: Client-side Sentry DSN / Public OAuth Client ID memang dirancang publik oleh vendor (Closed as Informative).")
    if vuln_type == "local_opt_in_debug" or "remote-debugging" in combined_text:
        kill_reasons.append("TRAP TERDETEKSI: Fitur debug lokal opt-in yang harus diaktifkan sendiri oleh pengguna bukan celah produksi.")
    if vuln_type == "self_data_only":
        kill_reasons.append("TRAP TERDETEKSI: Membaca data profil sendiri (/users/me) menggunakan token milik sendiri adalah perilaku normal, bukan BOLA/IDOR!")

    required_gate_keys = [
        ("q1_in_scope", "Aset belum dipastikan masuk daftar In-Scope program resmi."),
        ("q2_cross_boundary", "Belum melintasi batas hak akses (misal Akun A -> Akun B atau Unauth -> Data Privat)."),
        ("q3_not_public_design", "Pastikan perilaku ini bukan fitur dokumentasi publik (seperti API orderbook pasar)."),
        ("q4_live_verified", "Temuan baru sebatas simulasi/teori — wajib verifikasi aman pada akun uji milik sendiri."),
        ("q5_no_victim_trick", "Masih bergantung pada aksi tidak realistis dari korban (Self-XSS / pasang flag debug manual)."),
        ("q6_real_impact", "Belum ada dampak nyata pada Confidentiality, Integrity, atau Availability."),
        ("q7_pii_redacted", "Data sensitif pihak ketiga wajib di-redact sebelum dilampirkan ke laporan."),
    ]
    passed_count = 0
    for gk, warn_msg in required_gate_keys:
        if gates.get(gk):
            passed_count += 1
        else:
            warnings.append(warn_msg)

    if kill_reasons:
        verdict = "BLOCK — JANGAN DISUBMIT (Risiko Tinggi Ditutup Informative / N/A)"
        verdict_level = "DANGER"
    elif passed_count == 7:
        verdict = "PASS (7/7) — SIAP SUBMIT (High-Signal Report)"
        verdict_level = "SUCCESS"
    elif passed_count >= 5:
        verdict = f"HOLD ({passed_count}/7) — Lengkapi Rantai Bukti Dulu Sebelum Submit"
        verdict_level = "WARN"
    else:
        verdict = f"REJECT ({passed_count}/7) — Terlalu Lemah, Jangan Korbankan Skor Signal"
        verdict_level = "DANGER"

    today = datetime.date.today().isoformat()
    if template_mode == "csirt_id":
        report_md = (
            f"# [Responsible Disclosure] Laporan Kerentanan Keamanan — {target}\n"
            f"**Tanggal:** {today}  \n"
            f"**Target Aset:** `{target}` (`{endpoint}`)  \n"
            f"**Tingkat Keparahan:** {cvss['severity']} ({cvss['score']} — `{cvss['vector']}`)  \n\n"
            f"## 1. Ringkasan Eksekutif\n{summary or 'Ditemukan kelemahan kontrol keamanan yang memerlukan perbaikan segera demi perlindungan data sesuai UU No. 27 Tahun 2022 (PDP).'}\n\n"
            f"## 2. Dampak Keamanan\n- Skor CVSS v3.1: **{cvss['score']} ({cvss['severity']})**\n"
            f"- Vektor: `{cvss['vector']}`\n\n"
            f"## 3. Pernyataan Etika Pengujian\n"
            f"- Pengujian dilakukan secara pasif / terbatas pada akun milik pelapor sendiri.\n"
            f"- Tidak ada data pihak ketiga yang disimpan, diubah, atau disebarluaskan.\n\n"
            f"## 4. Rekomendasi Perbaikan (Remediasi)\n{remediation}\n"
        )
    else:
        report_md = (
            f"## Summary\n"
            f"**Title:** {title}  \n"
            f"**Asset:** `{target}` (`{endpoint}`)  \n"
            f"**Severity:** {cvss['severity']} ({cvss['score']}) — `{cvss['vector']}`\n\n"
            f"{summary or 'Describe the root cause, authorization boundary crossed, and concrete security impact clearly.'}\n\n"
            f"## Security Impact\n"
            f"Calculated CVSS v3.1 score is **{cvss['score']} ({cvss['severity']})** (`{cvss['vector']}`). "
            f"All validation was performed strictly against researcher-owned test accounts with zero disruption to other users.\n\n"
            f"## Recommended Remediation\n{remediation}\n"
        )

    return {
        "verdict": verdict,
        "verdict_level": verdict_level,
        "passed_gates": passed_count,
        "total_gates": 7,
        "kill_reasons": kill_reasons,
        "warnings": warnings,
        "cvss": cvss,
        "report_markdown": report_md,
    }


def _split_scope_rules(raw: str) -> list[str]:
    out: list[str] = []
    for part in re.split(r"[\n,;]+", raw or ""):
        p = part.strip().lower()
        if "://" in p:
            p = (urllib.parse.urlparse(p).hostname or "").strip().lower()
        p = p.split("/")[0].strip(".")
        if p:
            out.append(p)
    return out


def _host_matches_rule(host: str, rule: str) -> bool:
    host = host.lower().strip(".")
    rule = rule.lower().strip(".")
    if not rule:
        return False
    if rule.startswith("*."):
        suffix = rule[2:]
        return host == suffix or host.endswith("." + suffix)
    if "*" in rule:
        return fnmatch.fnmatch(host, rule)
    return host == rule


def match_domain_scope(host: str, scopes: list[dict[str, Any]]) -> dict[str, Any]:
    """Enforce authorized scope policy: explicit out-of-scope rules always override in-scope rules."""
    active_scopes = [s for s in (scopes or []) if int(s.get("active", 1)) == 1]
    if not active_scopes:
        return {
            "allowed": False,
            "matched_program": None,
            "matched_rule": None,
            "reason": "Belum ada program aktif di Scope Vault. Tambahkan domain resmi/izin di Tab 5 terlebih dahulu.",
        }

    for sc in active_scopes:
        for rule in _split_scope_rules(str(sc.get("out_of_scope", ""))):
            if _host_matches_rule(host, rule):
                return {
                    "allowed": False,
                    "matched_program": sc.get("program_name"),
                    "matched_rule": rule,
                    "reason": f"DIBLOKIR Scope Guard: '{host}' cocok dengan aturan OUT-OF-SCOPE '{rule}' pada program '{sc.get('program_name')}'.",
                }

    for sc in active_scopes:
        for rule in _split_scope_rules(str(sc.get("in_scope", ""))):
            if _host_matches_rule(host, rule):
                return {
                    "allowed": True,
                    "matched_program": sc.get("program_name"),
                    "matched_rule": rule,
                    "reason": f"Diizinkan: '{host}' cocok dengan aturan IN-SCOPE '{rule}' ({sc.get('program_name')}).",
                }

    return {
        "allowed": False,
        "matched_program": None,
        "matched_rule": None,
        "reason": f"DIBLOKIR Scope Guard: '{host}' tidak terdaftar pada daftar IN-SCOPE program aktif mana pun.",
    }


_SAST_SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__", "target",
    "dist", "build", ".wrangler", ".next", ".pytest_cache", ".mypy_cache",
}
_SAST_EXTS = {
    ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".html", ".htm",
    ".ps1", ".sh", ".yml", ".yaml", ".json", ".toml", ".cfg", ".conf",
    ".php", ".go", ".rs", ".java", ".cs",
}
_SAST_RULES: list[tuple[str, str, str, str, re.Pattern[str], str, bool]] = [
    (
        "SAST-SECRET-TOKEN",
        "CRITICAL",
        "A02: Cryptographic Failures",
        "Indikasi Secret/Token Hardcoded di Kode Sumber",
        re.compile(r"(?:ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{30,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)"),
        "Pindahkan seluruh kunci/token ke brankas environment (.env / secret manager) dan segera rotasi kunci bila sempat terpublikasi.",
        True,
    ),
    (
        "SAST-TLS-VERIFY",
        "HIGH",
        "A02: Cryptographic Failures",
        "Verifikasi Sertifikat TLS/SSL Dinonaktifkan",
        re.compile(r"(?:ssl\.CERT_NONE|verify\s*=\s*False|rejectUnauthorized\s*:\s*false)"),
        "Aktifkan validasi sertifikat TLS default agar koneksi HTTPS terlindungi dari serangan MITM.",
        False,
    ),
    (
        "SAST-CMD-SHELL",
        "HIGH",
        "A03: Injection",
        "Pemanggilan Shell Command Berisiko (shell=True / os.system)",
        re.compile(r"(?:shell\s*=\s*True|\bos\.system\s*\()"),
        "Gunakan daftar argumen (subprocess.run([...], shell=False)) tanpa interpolasi shell.",
        False,
    ),
    (
        "SAST-DYNAMIC-EVAL",
        "HIGH",
        "A03: Injection",
        "Eksekusi Kode Dinamis Berisiko (eval / exec / new Function)",
        re.compile(r"(?:\beval\s*\(|\bexec\s*\(|new\s+Function\s*\()"),
        "Hindari eval/exec; gunakan parser data yang aman seperti json.loads atau ast.literal_eval.",
        False,
    ),
    (
        "SAST-SQL-CONCAT",
        "HIGH",
        "A03: Injection",
        "Indikasi Interpolasi String pada Query SQL",
        re.compile(r"(?:execute|query)\s*\(\s*(?:f[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*\{|[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*[\"']\s*\+)"),
        "Gunakan parameterized query / prepared statements (?, %s, $1) untuk mencegah SQL Injection.",
        False,
    ),
    (
        "SAST-DOM-XSS",
        "MEDIUM",
        "A03: Injection",
        "Penggunaan DOM HTML Sink Tanpa Sanitasi Eksplisit",
        re.compile(r"(?:\.innerHTML\s*=|\.outerHTML\s*=|\bdocument\.write\s*\(|dangerouslySetInnerHTML)"),
        "Gunakan textContent atau sanitasi ketat (DOMPurify / escHtml) sebelum merender konten dinamis.",
        False,
    ),
    (
        "SAST-CORS-WILD",
        "MEDIUM",
        "A05: Security Misconfiguration",
        "Header CORS Wildcard (*)",
        re.compile(r"Access-Control-Allow-Origin[\"']?\s*[:=,]\s*[\"']\*[\"']"),
        "Batasi Access-Control-Allow-Origin hanya ke origin frontend yang dipercaya, khususnya pada endpoint terautentikasi.",
        False,
    ),
    (
        "SAST-DEBUG-ON",
        "MEDIUM",
        "A05: Security Misconfiguration",
        "Mode Debug Aktif di Kode",
        re.compile(r"(?:\bDEBUG\s*=\s*True\b|debug\s*=\s*True)"),
        "Nonaktifkan mode debug di produksi dan kendalikan hanya melalui environment variable.",
        False,
    ),
    (
        "SAST-WEAK-PIN",
        "MEDIUM",
        "A07: Identification and Authentication Failures",
        "Indikasi PIN Numerik Pendek Hardcoded",
        re.compile(r"[\"']pin[\"']\s*:\s*[\"']\d{3,5}[\"']"),
        "Ganti PIN statis pendek dengan token acak panjang (>=16 karakter) dari environment variable.",
        True,
    ),
    (
        "SAST-BIND-ALL",
        "LOW",
        "A05: Security Misconfiguration",
        "Server Bind ke Semua Interface (0.0.0.0)",
        re.compile(r"[\"']0\.0\.0\.0[\"']"),
        "Untuk layanan lokal/internal, bind ke 127.0.0.1 agar tidak terekspos ke jaringan LAN.",
        False,
    ),
]


def _redact_snippet(line: str, redact_secret: bool) -> str:
    s = line.strip()
    if len(s) > 140:
        s = s[:137] + "..."
    if redact_secret:
        s = re.sub(r"([A-Za-z0-9_\-]{4})[A-Za-z0-9_\-]{6,}([A-Za-z0-9_\-]{2})", r"\1***\2", s)
        s = re.sub(r'("pin"\s*:\s*")\d+(")', r"\1***\2", s)
    return s


def scan_local_project_sast(target_dir: str, allowed_root: str = r"D:\Game\DAFFA_PROJECTS") -> dict[str, Any]:
    """Offline, read-only local Static Application Security Testing (SAST) & Secret Hygiene scanner."""
    raw = (target_dir or "").strip()
    if not raw:
        raise ValueError("Masukkan path folder proyek lokal di bawah D:\\Game\\DAFFA_PROJECTS.")

    real_root = os.path.realpath(allowed_root)
    candidate = raw if os.path.isabs(raw) else os.path.join(real_root, raw)
    real_target = os.path.realpath(candidate)

    try:
        common = os.path.commonpath([real_root, real_target])
    except ValueError as exc:
        raise ValueError("Folder target harus berada di drive & root proyek yang diizinkan.") from exc

    if common.lower() != real_root.lower():
        raise ValueError(f"Akses ditolak: SAST Scanner dibatasi hanya untuk folder di dalam {real_root}.")
    if not os.path.isdir(real_target):
        raise ValueError(f"Folder tidak ditemukan: {real_target}")

    t0 = time.perf_counter()
    files_scanned = 0
    max_files = 400
    findings: list[dict[str, Any]] = []
    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    penalties = {"CRITICAL": 25, "HIGH": 12, "MEDIUM": 5, "LOW": 2}

    for cur_dir, dirnames, filenames in os.walk(real_target):
        dirnames[:] = [d for d in dirnames if d not in _SAST_SKIP_DIRS and not d.startswith(".git")]
        for fname in sorted(filenames):
            if files_scanned >= max_files:
                break
            low = fname.lower()
            if low == ".env" or low.startswith(".env.") or low.endswith((".pem", ".key", ".pfx", ".p12")):
                continue
            ext = os.path.splitext(low)[1]
            if ext not in _SAST_EXTS:
                continue
            fpath = os.path.join(cur_dir, fname)
            try:
                if os.path.getsize(fpath) > 300_000:
                    continue
                with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
            except OSError:
                continue

            files_scanned += 1
            rel_path = os.path.relpath(fpath, real_target)
            for idx, ln in enumerate(lines, start=1):
                for rid, sev, owasp, title, rx, fix, redact in _SAST_RULES:
                    if rx.search(ln):
                        sev_counts[sev] += 1
                        if len(findings) < 200:
                            findings.append({
                                "id": rid,
                                "severity": sev,
                                "owasp": owasp,
                                "title": title,
                                "file": rel_path.replace("\\", "/"),
                                "line": idx,
                                "evidence": _redact_snippet(ln, redact),
                                "remediation": fix,
                            })
        if files_scanned >= max_files:
            break

    deduction = sum(sev_counts[k] * penalties[k] for k in sev_counts)
    score = max(0, 100 - min(100, deduction))
    grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 55 else "D" if score >= 40 else "F"
    elapsed_ms = round((time.perf_counter() - t0) * 1000)
    scanned_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    md_lines = [
        f"# ASTRA SecPulse — Offline Local SAST Report",
        f"- **Folder:** `{real_target}`",
        f"- **Waktu:** {scanned_at} ({elapsed_ms} ms) | **File Dipindai:** {files_scanned}",
        f"- **Skor DevSecOps:** **{score}/100 ({grade})** | Critical: {sev_counts['CRITICAL']}, High: {sev_counts['HIGH']}, Medium: {sev_counts['MEDIUM']}, Low: {sev_counts['LOW']}",
        "",
        "## Daftar Temuan Statis",
    ]
    if not findings:
        md_lines.append("- Bersih: tidak ditemukan anti-pattern statis pada aturan aktif.")
    else:
        for fnd in findings[:80]:
            md_lines.append(f"- **[{fnd['severity']}] {fnd['id']} — {fnd['title']}** (`{fnd['file']}:{fnd['line']}` | {fnd['owasp']})")
            md_lines.append(f"  - Bukti: `{fnd['evidence']}`")
            md_lines.append(f"  - Perbaikan: {fnd['remediation']}")

    return {
        "target_dir": real_target,
        "files_scanned": files_scanned,
        "total_findings": sum(sev_counts.values()),
        "severity_counts": sev_counts,
        "score": score,
        "grade": grade,
        "elapsed_ms": elapsed_ms,
        "findings": findings,
        "report_markdown": "\n".join(md_lines),
        "scanned_at": scanned_at,
    }
