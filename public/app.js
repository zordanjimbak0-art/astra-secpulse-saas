(function () {
  "use strict";

  const tabs = ["posture", "linter", "triage", "vault", "sast"];
  let activeTab = "posture";
  let lastPostureMd = "";
  let lastSastMd = "";

  function switchTab(tabName) {
    if (!tabs.includes(tabName)) return;
    activeTab = tabName;
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === "tab-" + tabName);
    });
    if (tabName === "vault") {
      loadHistory();
    } else if (tabName === "sast") {
      loadScopes();
    }
  }

  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  // Keyboard Shortcuts (Alt+1..5, Ctrl+Enter)
  document.addEventListener("keydown", (ev) => {
    if (ev.altKey && ["1", "2", "3", "4", "5"].includes(ev.key)) {
      ev.preventDefault();
      switchTab(tabs[ parseInt(ev.key, 10) - 1 ]);
    } else if (ev.ctrlKey && ev.key === "Enter") {
      ev.preventDefault();
      if (activeTab === "posture") runDomainAudit();
      else if (activeTab === "linter") runStaticLinter();
      else if (activeTab === "triage") runTriageGate();
      else if (activeTab === "sast") runLocalSast();
    }
  });

  function escHtml(s) {
    const div = document.createElement("div");
    div.textContent = s == null ? "" : String(s);
    return div.innerHTML;
  }

  async function postJson(url, body) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const data = await res.json();
    if (!res.ok || !data.ok) {
      throw new Error(data.error || "Permintaan gagal diproses.");
    }
    return data.result;
  }

  // --- TAB 1: PASSIVE DOMAIN POSTURE ---
  document.getElementById("btnPresetCF").addEventListener("click", () => {
    document.getElementById("domainInput").value = "cloudflare.com";
  });
  document.getElementById("btnPresetEx").addEventListener("click", () => {
    document.getElementById("domainInput").value = "example.com";
  });

  async function runDomainAudit() {
    const btn = document.getElementById("btnRunDomain");
    const errBox = document.getElementById("domainError");
    errBox.classList.add("hidden");
    btn.disabled = true;
    btn.textContent = "Memeriksa Header, TLS & DNS Secara Pasif...";

    try {
      const res = await postJson("/api/audit-domain", {
        domain: document.getElementById("domainInput").value,
        authorized: document.getElementById("authCheckbox").checked,
        enforce_scope_guard: document.getElementById("scopeGuardCheckbox").checked,
      });
      lastPostureMd = res.report_markdown || "";

      const ring = document.getElementById("gradeRing");
      ring.className = "grade-ring " + (res.score >= 80 ? "grade-good" : res.score >= 55 ? "grade-mid" : "grade-bad");
      document.getElementById("gradeLetter").textContent = res.grade;
      document.getElementById("gradeScore").textContent = res.score + " / 100";
      document.getElementById("auditedDomainTitle").textContent = res.domain + " (HTTP " + res.http_status + ")";
      document.getElementById("auditedMetaText").textContent =
        "Selesai dalam " + res.elapsed_ms + " ms pada " + res.audited_at + " — 100% Pemeriksaan Pasif.";

      const badges = document.getElementById("tlsBadgeRow");
      badges.innerHTML =
        '<span class="mini-badge">TLS: ' + escHtml(res.tls.protocol) + "</span>" +
        '<span class="mini-badge">Issuer: ' + escHtml(res.tls.issuer) + "</span>" +
        '<span class="mini-badge">Sisa Sertifikat: ' + escHtml(res.tls.days_remaining) + " hari</span>";

      const listEl = document.getElementById("checksTableWrap");
      listEl.innerHTML = res.checks
        .map((c) => {
          const cls = c.passed
            ? "check-item"
            : c.severity === "HIGH"
            ? "check-item fail-high"
            : c.severity === "MEDIUM"
            ? "check-item fail-med"
            : "check-item fail-low";
          return (
            '<div class="' + cls + '">' +
            '<div class="check-head"><span>' + (c.passed ? "✅ " : "⚠️ ") + escHtml(c.name) + "</span>" +
            "<span>" + c.points + "/" + c.max_points + " pts (" + escHtml(c.severity) + ")</span></div>" +
            '<div class="check-detail">' + escHtml(c.detail) + "</div>" +
            (c.passed ? "" : '<div class="check-fix">Solusi: ' + escHtml(c.fix) + "</div>") +
            "</div>"
          );
        })
        .join("");

      document.getElementById("nginxSnippet").textContent = res.remediation.nginx;
      document.getElementById("expressSnippet").textContent = res.remediation.express;
      document.getElementById("postureResultsWrap").classList.remove("hidden");
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    } finally {
      btn.disabled = false;
      btn.textContent = "Jalankan Audit Postur Pasif (Ctrl+Enter)";
    }
  }

  document.getElementById("btnRunDomain").addEventListener("click", runDomainAudit);

  function copyFrom(elId, btnId) {
    const txt = document.getElementById(elId).textContent;
    navigator.clipboard.writeText(txt).then(() => {
      const b = document.getElementById(btnId);
      const old = b.textContent;
      b.textContent = "Tersalin!";
      setTimeout(() => { b.textContent = old; }, 1400);
    });
  }
  document.getElementById("btnCopyNginx").addEventListener("click", () => copyFrom("nginxSnippet", "btnCopyNginx"));
  document.getElementById("btnCopyExpress").addEventListener("click", () => copyFrom("expressSnippet", "btnCopyExpress"));
  document.getElementById("btnCopyReport").addEventListener("click", () => copyFrom("triageReportBox", "btnCopyReport"));
  document.getElementById("btnCopyPostureMd").addEventListener("click", () => {
    if (!lastPostureMd) return;
    navigator.clipboard.writeText(lastPostureMd).then(() => {
      const b = document.getElementById("btnCopyPostureMd");
      const old = b.textContent;
      b.textContent = "Tersalin!";
      setTimeout(() => { b.textContent = old; }, 1400);
    });
  });

  // --- TAB 2: OFFLINE STATIC LINTER ---
  document.getElementById("btnLoadSampleCode").addEventListener("click", () => {
    document.getElementById("codeSnippetInput").value = [
      "// Sampel Konfigurasi Frontend & Form yang Memiliki Celah Keamanan:",
      "const token = localStorage.getItem('token');",
      "const ssoService = 'http://localhost:8085/sso-internal/verify';",
      "document.getElementById('articleBox').innerHTML = apiResponse.rawHtmlContent;",
      '<div class="g-recaptcha" data-sitekey="6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI"></div>',
      '<input type="hidden" name="csrf_token" value="">',
      "fetch('/api/v1/attendance', { method: 'POST', body: JSON.stringify({ id_mahasiswa: userInputId, status: 'H' }) });",
    ].join("\n");

    // Sample 60-day TTL JWT (non-secret dummy payload for offline hygiene demo)
    const hdr = btoa(JSON.stringify({ alg: "HS256", typ: "JWT" })).replace(/=/g, "");
    const pay = btoa(JSON.stringify({ sub: "user-001", role: "student", nik: "3276000000000001", iat: 1700000000, exp: 1705184000 })).replace(/=/g, "");
    document.getElementById("jwtInput").value = hdr + "." + pay + ".dummy_signature_check";
  });

  async function runStaticLinter() {
    const out = document.getElementById("linterOutput");
    out.innerHTML = '<p class="muted">Menganalisis pola keamanan secara offline...</p>';
    try {
      const res = await postJson("/api/lint-code", {
        code: document.getElementById("codeSnippetInput").value,
        jwt: document.getElementById("jwtInput").value,
      });

      let html = "";
      if (res.jwt_analysis) {
        const j = res.jwt_analysis;
        html +=
          '<div class="check-item fail-med">' +
          '<div class="check-head"><span>🔑 Hasil Dekode Higienitas JWT</span><span>TTL: ' +
          escHtml(j.ttl_hours != null ? j.ttl_hours + " Jam" : "Tanpa exp") +
          "</span></div>" +
          '<div class="check-detail">Algoritma: <b>' + escHtml(j.header.alg) + "</b> | Klaim Payload: " + escHtml(j.payload_keys.join(", ")) + "</div>" +
          j.issues.map((iss) => '<div class="check-fix">• ' + escHtml(iss) + "</div>").join("") +
          "</div>";
      }

      if (res.findings.length === 0) {
        html += '<div class="check-item"><div class="check-head"><span>✅ Bersih</span><span>0 Anti-Pattern</span></div><div class="check-detail">Tidak ditemukan pola kunci reCAPTCHA demo, CSRF kosong, atau sink berbahaya pada potongan kode ini.</div></div>';
      } else {
        html += res.findings
          .map((f) => {
            const cls = f.severity === "CRITICAL" || f.severity === "HIGH" ? "check-item fail-high" : "check-item fail-med";
            return (
              '<div class="' + cls + '">' +
              '<div class="check-head"><span>🚨 [' + escHtml(f.severity) + "] " + escHtml(f.title) + "</span><span>" + escHtml(f.id) + "</span></div>" +
              '<div class="check-detail">Bukti Baris: <code>' + escHtml(f.evidence) + "</code></div>" +
              '<div class="check-fix">Perbaikan: ' + escHtml(f.remediation) + "</div>" +
              "</div>"
            );
          })
          .join("");
      }
      out.innerHTML = html;
    } catch (err) {
      out.innerHTML = '<div class="alert-error">' + escHtml(err.message) + "</div>";
    }
  }
  document.getElementById("btnRunLinter").addEventListener("click", runStaticLinter);

  // --- TAB 3: 7-QUESTION GATE & CVSS 3.1 ---
  async function runTriageGate() {
    try {
      const payload = {
        title: document.getElementById("trTitle").value,
        target: document.getElementById("trTarget").value,
        endpoint: document.getElementById("trEndpoint").value,
        vuln_type: document.getElementById("trVulnType").value,
        template: document.getElementById("trTemplate").value,
        summary: document.getElementById("trSummary").value,
        cvss: {
          AV: document.getElementById("cvAV").value,
          AC: document.getElementById("cvAC").value,
          PR: document.getElementById("cvPR").value,
          UI: document.getElementById("cvUI").value,
          S: document.getElementById("cvS").value,
          C: document.getElementById("cvC").value,
          I: document.getElementById("cvI").value,
          A: document.getElementById("cvA").value,
        },
        gates: {
          q1_in_scope: document.getElementById("g1").checked,
          q2_cross_boundary: document.getElementById("g2").checked,
          q3_not_public_design: document.getElementById("g3").checked,
          q4_live_verified: document.getElementById("g4").checked,
          q5_no_victim_trick: document.getElementById("g5").checked,
          q6_real_impact: document.getElementById("g6").checked,
          q7_pii_redacted: document.getElementById("g7").checked,
        },
      };

      const res = await postJson("/api/triage-gate", payload);
      const banner = document.getElementById("triageVerdictBanner");
      banner.className = "verdict-banner verdict-" + res.verdict_level;
      banner.textContent = res.verdict + " | CVSS " + res.cvss.score + " (" + res.cvss.severity + ")";

      const alertsEl = document.getElementById("triageAlerts");
      let alertsHtml = "";
      res.kill_reasons.forEach((kr) => {
        alertsHtml += '<div class="check-item fail-high"><div class="check-detail">⛔ ' + escHtml(kr) + "</div></div>";
      });
      res.warnings.forEach((w) => {
        alertsHtml += '<div class="check-item fail-med"><div class="check-detail">⚠️ ' + escHtml(w) + "</div></div>";
      });
      alertsEl.innerHTML = alertsHtml;
      document.getElementById("triageReportBox").textContent = res.report_markdown;
    } catch (err) {
      alert(err.message);
    }
  }
  document.getElementById("btnRunTriage").addEventListener("click", runTriageGate);

  // --- TAB 4: SQLITE VAULT HISTORY ---
  async function loadHistory() {
    const wrap = document.getElementById("historyList");
    try {
      const r = await fetch("/api/history");
      const d = await r.json();
      if (!d.items || d.items.length === 0) {
        wrap.innerHTML = '<p class="muted">Belum ada riwayat audit tersimpan di SQLite.</p>';
        return;
      }
      wrap.innerHTML = d.items
        .map(
          (it) =>
            '<div class="check-item">' +
            '<div class="check-head"><span>[' + escHtml(it.audit_type) + "] " + escHtml(it.target) + "</span>" +
            "<span>" + escHtml(it.score_or_severity) + " · " + escHtml(it.created_at) + "</span></div>" +
            '<div class="check-detail">' + escHtml(it.summary) + "</div></div>"
        )
        .join("");
    } catch (e) {
      wrap.innerHTML = '<p class="muted">Gagal memuat riwayat.</p>';
    }
  }
  document.getElementById("btnRefreshHistory").addEventListener("click", loadHistory);

  // --- TAB 5: AUTHORIZED SCOPE VAULT & OFFLINE LOCAL SAST ---
  async function loadScopes() {
    const wrap = document.getElementById("scopeList");
    try {
      const r = await fetch("/api/scopes");
      const d = await r.json();
      if (!d.items || d.items.length === 0) {
        wrap.innerHTML = '<p class="muted">Belum ada scope terdaftar. Klik <b>Muat Contoh Scope</b> atau isi manual aset resmi Anda.</p>';
        return;
      }
      wrap.innerHTML = d.items
        .map(
          (sc) =>
            '<div class="check-item">' +
            '<div class="check-head"><span>🛡️ ' + escHtml(sc.program_name) + " (" + escHtml(sc.platform) + ")</span>" +
            '<button type="button" class="btn-ghost btn-del-scope" data-scope-id="' + escHtml(sc.id) + '">Hapus</button></div>' +
            '<div class="check-detail"><b>In-Scope:</b> <code>' + escHtml(sc.in_scope) + "</code>" +
            (sc.out_of_scope ? ' | <b>Out-of-Scope:</b> <code>' + escHtml(sc.out_of_scope) + "</code>" : "") + "</div>" +
            (sc.policy_url ? '<div class="check-fix">Policy: ' + escHtml(sc.policy_url) + "</div>" : "") +
            "</div>"
        )
        .join("");
    } catch (e) {
      wrap.innerHTML = '<p class="muted">Gagal memuat Scope Vault.</p>';
    }
  }

  document.getElementById("scopeList").addEventListener("click", async (ev) => {
    const btn = ev.target.closest(".btn-del-scope");
    if (!btn) return;
    const id = btn.getAttribute("data-scope-id");
    try {
      await fetch("/api/scopes/" + encodeURIComponent(id), { method: "DELETE" });
      loadScopes();
    } catch (_) {}
  });

  document.getElementById("btnPresetScope").addEventListener("click", () => {
    document.getElementById("scopeProg").value = "Demo Authorized Domain";
    document.getElementById("scopePlatform").value = "Owned Asset";
    document.getElementById("scopeIn").value = "example.com, *.example.com, cloudflare.com";
    document.getElementById("scopeOut").value = "admin.example.com";
    document.getElementById("scopeUrl").value = "https://example.com/.well-known/security.txt";
  });

  document.getElementById("btnAddScope").addEventListener("click", async () => {
    const errBox = document.getElementById("scopeError");
    errBox.classList.add("hidden");
    try {
      await postJson("/api/scopes", {
        program_name: document.getElementById("scopeProg").value,
        platform: document.getElementById("scopePlatform").value,
        in_scope: document.getElementById("scopeIn").value,
        out_of_scope: document.getElementById("scopeOut").value,
        policy_url: document.getElementById("scopeUrl").value,
      });
      document.getElementById("scopeProg").value = "";
      document.getElementById("scopeIn").value = "";
      document.getElementById("scopeOut").value = "";
      document.getElementById("scopeUrl").value = "";
      loadScopes();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    }
  });

  document.getElementById("btnSastPreset1").addEventListener("click", () => {
    document.getElementById("sastPathInput").value = "Astra_SecPulse_SaaS";
  });
  document.getElementById("btnSastPreset2").addEventListener("click", () => {
    document.getElementById("sastPathInput").value = "ASTRA_ABSEN_CF";
  });
  document.getElementById("btnSastPreset3").addEventListener("click", () => {
    document.getElementById("sastPathInput").value = "ASTRA_ACADEMIA";
  });

  async function runLocalSast() {
    const btn = document.getElementById("btnRunSast");
    const errBox = document.getElementById("sastError");
    const wrap = document.getElementById("sastSummaryWrap");
    errBox.classList.add("hidden");
    btn.disabled = true;
    btn.textContent = "Memindai Kode Lokal Secara Offline...";
    try {
      const res = await postJson("/api/scan-repo", {
        target_dir: document.getElementById("sastPathInput").value,
      });
      lastSastMd = res.report_markdown || "";
      document.getElementById("sastSummaryHead").textContent =
        "Skor " + res.grade + " (" + res.score + "/100) — " + res.files_scanned + " file (" + res.elapsed_ms + " ms)";
      const sc = res.severity_counts;
      document.getElementById("sastBadgeRow").innerHTML =
        '<span class="mini-badge">CRITICAL: ' + sc.CRITICAL + "</span>" +
        '<span class="mini-badge">HIGH: ' + sc.HIGH + "</span>" +
        '<span class="mini-badge">MEDIUM: ' + sc.MEDIUM + "</span>" +
        '<span class="mini-badge">LOW: ' + sc.LOW + "</span>";
      const listEl = document.getElementById("sastFindingsList");
      if (!res.findings || res.findings.length === 0) {
        listEl.innerHTML = '<div class="check-item"><div class="check-head"><span>✅ Bersih</span><span>0 Temuan</span></div><div class="check-detail">Tidak ditemukan anti-pattern keamanan statis pada proyek ini.</div></div>';
      } else {
        listEl.innerHTML = res.findings
          .map((f) => {
            const cls = f.severity === "CRITICAL" || f.severity === "HIGH" ? "check-item fail-high" : f.severity === "MEDIUM" ? "check-item fail-med" : "check-item fail-low";
            return (
              '<div class="' + cls + '">' +
              '<div class="check-head"><span>[' + escHtml(f.severity) + "] " + escHtml(f.title) + "</span><span>" + escHtml(f.file) + ":" + escHtml(f.line) + "</span></div>" +
              '<div class="check-detail"><b>' + escHtml(f.owasp) + "</b> · <code>" + escHtml(f.evidence) + "</code></div>" +
              '<div class="check-fix">Perbaikan: ' + escHtml(f.remediation) + "</div></div>"
            );
          })
          .join("");
      }
      wrap.classList.remove("hidden");
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove("hidden");
    } finally {
      btn.disabled = false;
      btn.textContent = "Jalankan Audit SAST Lokal (Ctrl+Enter)";
    }
  }
  document.getElementById("btnRunSast").addEventListener("click", runLocalSast);

  document.getElementById("btnCopySastMd").addEventListener("click", () => {
    if (!lastSastMd) return;
    navigator.clipboard.writeText(lastSastMd).then(() => {
      const b = document.getElementById("btnCopySastMd");
      const old = b.textContent;
      b.textContent = "Tersalin!";
      setTimeout(() => { b.textContent = old; }, 1400);
    });
  });
})();
