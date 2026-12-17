# 🛡️ ASTRA SecPulse SaaS & PowerShell Suite v2.0

**Authorized Passive Security Posture Grader, Strict Scope Guard, Offline SAST Repo Scanner, JWT Linter, Windows Host Hardening Auditor & 7-Gate Bug Bounty Triage Platform.**

Dirancang ringan (**0 MB VRAM**, `<20 MB RAM`, tanpa dependensi eksternal berat), dilengkapi proteksi **Anti-SSRF**, serta kompatibel penuh dengan **Keyboard Full-Size & 60%** (`Alt+1..5`, `Ctrl+Enter`, & menu `1-5 / Q`).

---

## ✨ Dua Edisi dalam Satu Repositori

### 1. Web SaaS Edition (`server.py` + `public/`)
* **Passive Domain Security Posture Grader (`A+` s.d. `F`):** Memeriksa 10 kontrol pertahanan pasif (SSL/TLS handshake & masa berlaku sertifikat, HSTS, CSP, Anti-Clickjacking, `nosniff`, Referrer/Permissions Policy, CORS hygiene, Cookie flags, DNS `SPF` & `DMARC` via DoH, serta RFC 9116 `security.txt`).
* **Auto-Remediation Generator & Markdown Export:** Menghasilkan konfigurasi penguatan siap salin untuk **Nginx** dan **Node.js Express (`helmet`)**, serta salinan laporan cepat dalam format Markdown (`Salin Laporan MD`).
* **Strict Scope Guard & Offline SAST Repo Scanner (Tab 5):** Pengecekan proyek lokal secara *offline* dengan proteksi path terbatasi untuk mendeteksi indikasi secret/token hardcoded, pola berisiko SAST, serta memvalidasi domain target terhadap daftar *In-Scope / Out-of-Scope* sebelum audit pasif dijalankan.
* **Offline Static Security & JWT Linter:** Analisis lokal di memori (0 trafik jaringan) untuk mendeteksi kunci reCAPTCHA demo/test, CSRF token kosong, rantai *DOM XSS + `localStorage` JWT*, kebocoran URL `localhost`, serta dekode masa aktif (`TTL`) & klaim sensitif pada JWT.
* **7-Question Anti-N/A Gate & Official CVSS v3.1 Calculator:** Kalkulator matematis sesuai spesifikasi FIRST.org CVSS v3.1, pendeteksi otomatis jebakan laporan *Informative / N/A*, dan generator laporan format **HackerOne/Bugcrowd** maupun **CSIRT Indonesia (UU PDP No. 27/2022)**.
* **SQLite Audit Vault:** Penyimpanan riwayat audit lokal otomatis.

### 2. Native PowerShell CLI / TUI Edition (`Astra-SecPulse.ps1`)
Berdiri sendiri 100% di **Windows PowerShell 5.1 & PowerShell 7+** tanpa memerlukan Python:
* Mode Menu Interaktif Berwarna (`1-5` & `Q`) maupun Mode Parameter Satu Baris (`-Action Domain | LocalHost | Lint | Cvss`).
* Termasuk modul tambahan **Windows Local Host Hardening Auditor** (*Blue Team Read-Only*): memeriksa *Windows Defender Real-Time & Tamper Protection*, 3 profil *Windows Firewall*, *UAC*, *RDP & NLA*, mitigasi *SMBv1*, serta eksposur port TCP non-loopback.

---

## 🚀 Cara Menjalankan

### A. Web SaaS Platform
```bash
python server.py
# Buka di browser: http://127.0.0.1:47950
```
*(Di Windows dapat langsung klik dua kali `BUKA_SECPULSE_SAAS.bat`)*

### B. Native PowerShell CLI / TUI
```powershell
# Mode Menu Interaktif (TUI)
powershell -ExecutionPolicy Bypass -File .\Astra-SecPulse.ps1

# Mode Cepat CLI
.\Astra-SecPulse.ps1 -Action Domain -Target "cloudflare.com" -Authorized -ExportReport ".\audit_report.md"
.\Astra-SecPulse.ps1 -Action LocalHost
.\Astra-SecPulse.ps1 -Action Lint -Path ".\public"
.\Astra-SecPulse.ps1 -Action Cvss -Vector "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
```

---

## ⚖️ Etika Penggunaan
Platform ini murni bersifat **defensif, pasif, dan non-intrusif**. Pemeriksaan postur domain hanya ditujukan untuk aset milik sendiri atau program *Vulnerability Disclosure / Bug Bounty* yang memberikan otorisasi resmi.
