"""
ASTRA SecPulse SaaS v1.1 - Production HTTP Server, Per-IP Rate Limiter & SQLite Vault
Port: 47950 | Memory Footprint: <20 MB RAM | 0 MB VRAM
"""
from __future__ import annotations

import collections
import datetime
import hmac
import json
import mimetypes
import os
import sqlite3
import sys
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PUBLIC_DIR = os.path.join(BASE_DIR, "public")
DB_PATH = os.path.join(BASE_DIR, "secpulse.db")
API_KEY_REQUIRED = os.environ.get("SECPULSE_API_KEY", "").strip()
RATE_LIMIT_MAX_REQ = int(os.environ.get("SECPULSE_RATE_LIMIT", "20"))
RATE_LIMIT_WINDOW_SEC = 60.0

_rate_lock = threading.Lock()
_ip_hits: dict[str, collections.deque[float]] = {}


def check_rate_limit(client_ip: str) -> tuple[bool, int]:
    """Thread-safe sliding-window per-IP rate limiter."""
    now = time.monotonic()
    with _rate_lock:
        dq = _ip_hits.setdefault(client_ip, collections.deque())
        while dq and (now - dq[0]) > RATE_LIMIT_WINDOW_SEC:
            dq.popleft()
        if len(dq) >= RATE_LIMIT_MAX_REQ:
            retry_after = max(1, int(RATE_LIMIT_WINDOW_SEC - (now - dq[0])))
            return False, retry_after
        dq.append(now)
        return True, 0

if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from auditor_service import (  # noqa: E402
    audit_domain_posture,
    calculate_cvss31,
    evaluate_triage_gate,
    extract_clean_hostname,
    lint_static_code,
    match_domain_scope,
    scan_local_project_sast,
)

ALLOWED_SAST_ROOT = os.environ.get("SECPULSE_SAST_ROOT", r"D:\Game\DAFFA_PROJECTS")


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                audit_type TEXT NOT NULL,
                target TEXT NOT NULL,
                score_or_severity TEXT NOT NULL,
                summary TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS authorized_scopes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                program_name TEXT NOT NULL,
                platform TEXT NOT NULL,
                in_scope TEXT NOT NULL,
                out_of_scope TEXT NOT NULL,
                policy_url TEXT NOT NULL,
                notes TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def list_scopes() -> list[dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, program_name, platform, in_scope, out_of_scope, policy_url, notes, active, created_at FROM authorized_scopes ORDER BY id DESC"
        ).fetchall()
        return [dict(r) for r in rows]


def create_scope(data: dict) -> int:
    prog = str(data.get("program_name") or "").strip()
    in_scope = str(data.get("in_scope") or "").strip()
    if not prog or not in_scope:
        raise ValueError("Nama program dan daftar domain IN-SCOPE wajib diisi.")
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(
            """
            INSERT INTO authorized_scopes (program_name, platform, in_scope, out_of_scope, policy_url, notes, active, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                prog,
                str(data.get("platform") or "Owned / VDP").strip(),
                in_scope,
                str(data.get("out_of_scope") or "").strip(),
                str(data.get("policy_url") or "").strip(),
                str(data.get("notes") or "").strip(),
                1 if data.get("active", True) else 0,
                now_str,
            ),
        )
        conn.commit()
        return int(cur.lastrowid)


def delete_scope(scope_id: int) -> bool:
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute("DELETE FROM authorized_scopes WHERE id = ?", (scope_id,))
        conn.commit()
        return cur.rowcount > 0


def save_history(audit_type: str, target: str, score_or_sev: str, summary: str, payload: dict) -> int:
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(
            "INSERT INTO audit_history (audit_type, target, score_or_severity, summary, payload_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (audit_type, target, score_or_sev, summary, json.dumps(payload, ensure_ascii=False), now_str),
        )
        conn.commit()
        return int(cur.lastrowid)


def list_history(limit: int = 30) -> list[dict]:
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT id, audit_type, target, score_or_severity, summary, created_at FROM audit_history ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]


class SecPulseHandler(BaseHTTPRequestHandler):
    server_version = "SecPulseSaaS"
    sys_version = ""

    def log_message(self, fmt: str, *args) -> None:
        sys.stdout.write(f"[SecPulse] {self.address_string()} - {fmt % args}\n")

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none';",
        )

    def _send_json(self, status: int, data: dict) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 2_000_000:
            return {}
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8", errors="replace"))

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        route = parsed.path

        if route == "/api/health":
            self._send_json(
                200,
                {
                    "ok": True,
                    "service": "ASTRA SecPulse SaaS v2.0",
                    "history_count": len(list_history(100)),
                    "scopes_count": len(list_scopes()),
                },
            )
            return

        if route == "/api/history":
            self._send_json(200, {"ok": True, "items": list_history(40)})
            return

        if route == "/api/scopes":
            self._send_json(200, {"ok": True, "items": list_scopes(), "sast_root": ALLOWED_SAST_ROOT})
            return

        if route == "/.well-known/security.txt":
            txt = b"Contact: mailto:security@secpulse.local\nPreferred-Languages: id, en\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(txt)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(txt)
            return

        # Serve static SPA files safely (prevent path traversal)
        rel = "index.html" if route in ("/", "") else route.lstrip("/")
        full_path = os.path.normpath(os.path.join(PUBLIC_DIR, rel))
        if not full_path.startswith(os.path.normpath(PUBLIC_DIR)) or not os.path.isfile(full_path):
            self._send_json(404, {"ok": False, "error": "Not found"})
            return

        ctype, _ = mimetypes.guess_type(full_path)
        with open(full_path, "rb") as f:
            content = f.read()
        self.send_response(200)
        self.send_header("Content-Type", f"{ctype or 'application/octet-stream'}; charset=utf-8" if (ctype or "").startswith("text/") or full_path.endswith(".js") else (ctype or "application/octet-stream"))
        self.send_header("Content-Length", str(len(content)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(content)

    def do_DELETE(self) -> None:
        route = urlparse(self.path).path
        if API_KEY_REQUIRED:
            supplied_key = (self.headers.get("X-API-Key") or "").strip()
            if not hmac.compare_digest(supplied_key, API_KEY_REQUIRED):
                self._send_json(401, {"ok": False, "error": "Unauthorized: Valid X-API-Key header required."})
                return
        if route.startswith("/api/scopes/"):
            sid_str = route.split("/api/scopes/", 1)[1].strip("/")
            if not sid_str.isdigit():
                self._send_json(400, {"ok": False, "error": "Invalid scope ID"})
                return
            ok = delete_scope(int(sid_str))
            self._send_json(200 if ok else 404, {"ok": ok, "deleted_id": int(sid_str)})
            return
        self._send_json(404, {"ok": False, "error": "Unknown DELETE endpoint"})

    def do_POST(self) -> None:
        route = urlparse(self.path).path
        client_ip = self.client_address[0] if self.client_address else "unknown"

        # 1. Optional API Key Guard (active when SECPULSE_API_KEY env var is set in cloud production)
        if API_KEY_REQUIRED:
            supplied_key = (self.headers.get("X-API-Key") or "").strip()
            if not hmac.compare_digest(supplied_key, API_KEY_REQUIRED):
                self._send_json(401, {"ok": False, "error": "Unauthorized: Valid X-API-Key header required."})
                return

        # 2. Per-IP Sliding Window Rate Limiter
        allowed, retry_sec = check_rate_limit(client_ip)
        if not allowed:
            body = json.dumps(
                {"ok": False, "error": f"Rate limit terlampaui ({RATE_LIMIT_MAX_REQ} req/menit). Coba lagi dalam {retry_sec} detik."},
                ensure_ascii=False,
            ).encode("utf-8")
            self.send_response(429)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Retry-After", str(retry_sec))
            self.send_header("Content-Length", str(len(body)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(body)
            return

        try:
            payload = self._read_json_body()
            if route == "/api/audit-domain":
                raw_dom = str(payload.get("domain", ""))
                enforce_guard = bool(payload.get("enforce_scope_guard", False))
                scope_info = None
                if enforce_guard:
                    host_clean = extract_clean_hostname(raw_dom)
                    scope_info = match_domain_scope(host_clean, list_scopes())
                    if not scope_info["allowed"]:
                        self._send_json(403, {"ok": False, "error": scope_info["reason"], "scope_check": scope_info})
                        return
                res = audit_domain_posture(
                    raw_domain=raw_dom,
                    authorized=bool(payload.get("authorized", False)),
                )
                if scope_info:
                    res["scope_check"] = scope_info
                rec_id = save_history(
                    "DOMAIN_POSTURE",
                    res["domain"],
                    f"{res['grade']} ({res['score']}/100)",
                    f"HTTP {res['http_status']} | TLS: {res['tls'].get('protocol')} | {res['elapsed_ms']} ms",
                    res,
                )
                res["history_id"] = rec_id
                self._send_json(200, {"ok": True, "result": res})
                return

            if route == "/api/scopes":
                sid = create_scope(payload)
                self._send_json(201, {"ok": True, "result": {"id": sid, "items": list_scopes()}})
                return

            if route == "/api/scan-repo":
                res = scan_local_project_sast(
                    target_dir=str(payload.get("target_dir", "")),
                    allowed_root=ALLOWED_SAST_ROOT,
                )
                save_history(
                    "LOCAL_SAST",
                    os.path.basename(res["target_dir"]) or res["target_dir"],
                    f"{res['grade']} ({res['score']}/100)",
                    f"{res['files_scanned']} file | {res['total_findings']} temuan ({res['severity_counts']['CRITICAL']}C/{res['severity_counts']['HIGH']}H/{res['severity_counts']['MEDIUM']}M/{res['severity_counts']['LOW']}L)",
                    res,
                )
                self._send_json(200, {"ok": True, "result": res})
                return

            if route == "/api/lint-code":
                res = lint_static_code(
                    code=str(payload.get("code", "")),
                    jwt_input=str(payload.get("jwt", "")),
                )
                save_history(
                    "STATIC_LINTER",
                    f"Snippet ({res['scanned_chars']} chars)",
                    f"{res['total_findings']} Temuan",
                    "Analisis statis offline kode/konfigurasi & higienitas JWT",
                    res,
                )
                self._send_json(200, {"ok": True, "result": res})
                return

            if route == "/api/triage-gate":
                res = evaluate_triage_gate(payload)
                save_history(
                    "TRIAGE_GATE",
                    str(payload.get("target") or "Draft"),
                    f"{res['cvss']['severity']} ({res['cvss']['score']})",
                    res["verdict"],
                    res,
                )
                self._send_json(200, {"ok": True, "result": res})
                return

            if route == "/api/cvss":
                self._send_json(200, {"ok": True, "result": calculate_cvss31(payload)})
                return

            self._send_json(404, {"ok": False, "error": "Unknown API endpoint"})
        except ValueError as ve:
            self._send_json(400, {"ok": False, "error": str(ve)})
        except Exception as exc:
            traceback.print_exc()
            self._send_json(500, {"ok": False, "error": f"Internal error: {exc}"})


def run_server(host: str = "127.0.0.1", port: int = 47950) -> None:
    init_db()
    httpd = ThreadingHTTPServer((host, port), SecPulseHandler)
    print(f"============================================================")
    print(f"  ASTRA SecPulse SaaS v2.0 ONLINE -> http://{host}:{port}")
    print(f"  Database Vault : {DB_PATH}")
    print(f"  Mode           : Defensive Posture + Scope Guard + Offline SAST + Triage Gate")
    print(f"============================================================")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[SecPulse] Shutting down cleanly.")
        httpd.server_close()


if __name__ == "__main__":
    port_arg = int(os.environ.get("SECPULSE_PORT", "47950"))
    run_server(port=port_arg)
