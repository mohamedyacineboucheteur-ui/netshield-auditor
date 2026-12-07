(function () {
  "use strict";

  const LOCAL_HISTORY_KEY = "netshield_local_history_v1";
  const LOCAL_POLICY_KEY = "netshield_local_policy_v1";

  const state = {
    lang: "ar",
    samples: (window.NetShieldOffline && window.NetShieldOffline.SAMPLES) || [],
    policy: (window.NetShieldOffline && window.NetShieldOffline.DEFAULT_POLICY) || {},
    currentReport: null,
    activeFilter: "all",
    searchQuery: "",
    statusKey: "",
    deferredInstallPrompt: null,
  };

  const els = {
    installAppBtn: document.getElementById("installAppBtn"),
    installModal: document.getElementById("installModal"),
    closeInstallModalBtn: document.getElementById("closeInstallModalBtn"),
    policyBtn: document.getElementById("policyBtn"),
    policyModal: document.getElementById("policyModal"),
    closePolicyModalBtn: document.getElementById("closePolicyModalBtn"),
    policyEditor: document.getElementById("policyEditor"),
    savePolicyBtn: document.getElementById("savePolicyBtn"),
    resetPolicyBtn: document.getElementById("resetPolicyBtn"),
    policyStatusText: document.getElementById("policyStatusText"),
    liveScanBtn: document.getElementById("liveScanBtn"),
    langToggle: document.getElementById("langToggle"),
    langToggleLabel: document.getElementById("langToggleLabel"),
    historyBtn: document.getElementById("historyBtn"),
    historyDrawer: document.getElementById("historyDrawer"),
    closeHistoryBtn: document.getElementById("closeHistoryBtn"),
    clearHistoryBtn: document.getElementById("clearHistoryBtn"),
    historyList: document.getElementById("historyList"),
    auditName: document.getElementById("auditName"),
    auditMode: document.getElementById("auditMode"),
    samplesContainer: document.getElementById("samplesContainer"),
    dropZone: document.getElementById("dropZone"),
    auditInput: document.getElementById("auditInput"),
    fileInput: document.getElementById("fileInput"),
    clearInputBtn: document.getElementById("clearInputBtn"),
    runAuditBtn: document.getElementById("runAuditBtn"),
    statusText: document.getElementById("statusText"),
    scoreRingProgress: document.getElementById("scoreRingProgress"),
    scoreValue: document.getElementById("scoreValue"),
    gradeBadge: document.getElementById("gradeBadge"),
    detectedModeText: document.getElementById("detectedModeText"),
    countCritical: document.getElementById("countCritical"),
    countHigh: document.getElementById("countHigh"),
    countMedium: document.getElementById("countMedium"),
    countLow: document.getElementById("countLow"),
    countInfo: document.getElementById("countInfo"),
    diffCard: document.getElementById("diffCard"),
    diffScoreDelta: document.getElementById("diffScoreDelta"),
    diffMetaText: document.getElementById("diffMetaText"),
    diffGrid: document.getElementById("diffGrid"),
    socketsCard: document.getElementById("socketsCard"),
    socketsStatsBadge: document.getElementById("socketsStatsBadge"),
    socketsTableBody: document.getElementById("socketsTableBody"),
    logInsightsCard: document.getElementById("logInsightsCard"),
    logInsightsGrid: document.getElementById("logInsightsGrid"),
    searchFindings: document.getElementById("searchFindings"),
    severityFilter: document.getElementById("severityFilter"),
    findingsList: document.getElementById("findingsList"),
    exportJsonBtn: document.getElementById("exportJsonBtn"),
    exportMdBtn: document.getElementById("exportMdBtn"),
  };

  function t(key) {
    return (window.I18N[state.lang] && window.I18N[state.lang][key]) || key;
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function setStatusKey(key) {
    state.statusKey = key;
    els.statusText.textContent = key ? t(key) : "";
  }

  function applyLanguage(lang) {
    state.lang = lang;
    const html = document.documentElement;
    html.lang = lang;
    html.dir = lang === "ar" ? "rtl" : "ltr";
    els.langToggleLabel.textContent = lang === "ar" ? "English (LTR)" : "العربية (RTL)";

    document.querySelectorAll("[data-i18n]").forEach((node) => {
      const key = node.getAttribute("data-i18n");
      node.textContent = t(key);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach((node) => {
      const key = node.getAttribute("data-i18n-placeholder");
      node.setAttribute("placeholder", t(key));
    });

    if (state.statusKey) {
      els.statusText.textContent = t(state.statusKey);
    }

    renderSamples();
    if (state.currentReport) {
      renderReport(state.currentReport);
    }
  }

  function renderSamples() {
    els.samplesContainer.innerHTML = "";
    state.samples.forEach((sample) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "chip";
      btn.textContent = state.lang === "ar" ? sample.title_ar : sample.title_en;
      btn.addEventListener("click", () => {
        els.auditInput.value = sample.content;
        els.auditMode.value = sample.mode;
        els.auditName.value = state.lang === "ar" ? sample.title_ar : sample.title_en;
      });
      els.samplesContainer.appendChild(btn);
    });
  }

  function updateScoreRing(score) {
    const circumference = 314.16;
    const offset = circumference - (Math.max(0, Math.min(100, score)) / 100) * circumference;
    els.scoreRingProgress.style.strokeDashoffset = String(offset);

    let color = "#10b981";
    if (score < 45) color = "#ef4444";
    else if (score < 70) color = "#f97316";
    else if (score < 90) color = "#eab308";
    els.scoreRingProgress.style.stroke = color;
  }

  function renderDiff(diff) {
    if (!diff) {
      els.diffCard.classList.add("hidden");
      return;
    }
    els.diffCard.classList.remove("hidden");

    const delta = Number(diff.score_delta || 0);
    const deltaStr = delta > 0 ? `+${delta}` : String(delta);
    els.diffScoreDelta.textContent = `${t("diffScoreDelta")}: ${deltaStr}`;
    els.diffScoreDelta.className = `pill ${delta > 0 ? "delta-pos" : delta < 0 ? "delta-neg" : "delta-zero"}`;

    els.diffMetaText.textContent = `${t("diffCompareWith")} ${diff.previous_audit_name || "Previous"} (${diff.previous_score}/100)`;

    const openedHtml = (diff.newly_opened_ports || []).length
      ? diff.newly_opened_ports.map((p) => `<li><code>${escapeHtml(p.address)}:${p.port}/${escapeHtml(p.protocol)}</code> (${escapeHtml(p.service || "")})</li>`).join("")
      : `<li>${escapeHtml(t("diffNone"))}</li>`;
    const closedHtml = (diff.closed_ports || []).length
      ? diff.closed_ports.map((p) => `<li><code>${escapeHtml(p.address)}:${p.port}/${escapeHtml(p.protocol)}</code> (${escapeHtml(p.service || "")})</li>`).join("")
      : `<li>${escapeHtml(t("diffNone"))}</li>`;

    els.diffGrid.innerHTML = `
      <div class="insight-box">
        <strong>${t("diffOpenedPorts")} (${(diff.newly_opened_ports || []).length})</strong>
        <ul class="insight-list">${openedHtml}</ul>
      </div>
      <div class="insight-box">
        <strong>${t("diffClosedPorts")} (${(diff.closed_ports || []).length})</strong>
        <ul class="insight-list">${closedHtml}</ul>
      </div>
      <div class="insight-box">
        <strong>${t("diffNewFindings")} / ${t("diffResolvedFindings")}</strong>
        <ul class="insight-list">
          <li>${t("diffNewFindings")}: ${diff.new_findings_count || 0}</li>
          <li>${t("diffResolvedFindings")}: ${diff.resolved_findings_count || 0}</li>
        </ul>
      </div>
    `;
  }

  function renderSocketsTable(parsedPorts, socketStats) {
    const listening = (parsedPorts || []).filter((p) => p.listening);
    if (!listening.length && !(socketStats && socketStats.ignored_non_listening)) {
      els.socketsCard.classList.add("hidden");
      return;
    }
    els.socketsCard.classList.remove("hidden");

    const ignored = (socketStats && socketStats.ignored_non_listening) || 0;
    els.socketsStatsBadge.textContent = `${t("ignoredTransientLabel")} ${ignored}`;

    const labelMap = {
      baseline: "BASELINE / ALLOWED",
      os_baseline: "OS BASELINE",
      localhost: "LOCALHOST",
      unexpected: "UNEXPECTED",
      wildcard: "WILDCARD",
      non_local: "NON-LOCAL",
    };

    els.socketsTableBody.innerHTML = listening
      .slice(0, 60)
      .map((s) => {
        const procText = s.pid ? `${s.service} (PID ${s.pid})` : s.service;
        const pStatus = s.policy_status || "non_local";
        const badgeText = labelMap[pStatus] || pStatus.toUpperCase();
        return `
          <tr>
            <td><code>${escapeHtml(s.protocol)}</code></td>
            <td><code>${escapeHtml(s.address)}</code></td>
            <td><strong>${s.port}</strong></td>
            <td>${escapeHtml(procText)}</td>
            <td><code>${escapeHtml(s.state || "LISTENING")}</code></td>
            <td><span class="policy-pill policy-${escapeHtml(pStatus)}">${escapeHtml(badgeText)}</span></td>
          </tr>
        `;
      })
      .join("");
  }

  function renderLogInsights(stats) {
    if (!stats || (!stats.failed_auth_total && !stats.blocked_packets_total)) {
      els.logInsightsCard.classList.add("hidden");
      return;
    }
    els.logInsightsCard.classList.remove("hidden");

    const topIps = (stats.top_failed_ips || [])
      .map((item) => `<li><code>${escapeHtml(item.ip)}</code> — ${item.count}</li>`)
      .join("");
    const topUsers = (stats.top_targeted_users || [])
      .map((item) => `<li><code>${escapeHtml(item.user)}</code> — ${item.count}</li>`)
      .join("");
    const topPorts = (stats.top_blocked_ports || [])
      .map((item) => `<li>Port <code>${escapeHtml(item.port)}</code> — ${item.count}</li>`)
      .join("");

    els.logInsightsGrid.innerHTML = `
      <div class="insight-box">
        <strong>${t("logTotals")}</strong>
        <ul class="insight-list">
          <li>${t("eventsLabel")}: ${stats.total_lines || 0}</li>
          <li>${t("failedAuthLabel")}: ${stats.failed_auth_total || 0}</li>
          <li>${t("blockedPacketsLabel")}: ${stats.blocked_packets_total || 0}</li>
        </ul>
      </div>
      ${topIps ? `<div class="insight-box"><strong>${t("topFailedIps")}</strong><ul class="insight-list">${topIps}</ul></div>` : ""}
      ${topUsers ? `<div class="insight-box"><strong>${t("topUsers")}</strong><ul class="insight-list">${topUsers}</ul></div>` : ""}
      ${topPorts ? `<div class="insight-box"><strong>${t("topBlockedPorts")}</strong><ul class="insight-list">${topPorts}</ul></div>` : ""}
    `;
  }

  function renderFindings(findings) {
    const query = state.searchQuery.trim().toLowerCase();
    const filtered = findings.filter((item) => {
      if (state.activeFilter !== "all" && item.severity !== state.activeFilter) {
        return false;
      }
      if (!query) return true;
      const haystack = `${item.title_en} ${item.title_ar} ${item.description_en} ${item.description_ar} ${item.evidence} ${item.category}`.toLowerCase();
      return haystack.includes(query);
    });

    if (!filtered.length) {
      const msg = findings.length === 0 ? t("noFindingsPassed") : t("emptyStateText");
      const cls = findings.length === 0 ? "empty-state passed" : "empty-state";
      els.findingsList.innerHTML = `<div class="${cls}"><p>${escapeHtml(msg)}</p></div>`;
      return;
    }

    els.findingsList.innerHTML = "";
    filtered.forEach((item) => {
      const title = state.lang === "ar" ? item.title_ar : item.title_en;
      const desc = state.lang === "ar" ? item.description_ar : item.description_en;
      const rem = state.lang === "ar" ? item.remediation_ar : item.remediation_en;
      const sevMap = {
        critical: t("sevCritical"),
        high: t("sevHigh"),
        medium: t("sevMedium"),
        low: t("sevLow"),
        info: t("sevInfo"),
      };
      const lineBadge = item.line_number ? `<span class="cat-badge">${t("linePrefix")} ${item.line_number}</span>` : "";
      const cmdHtml = item.command_hint
        ? `<div class="cmd-row"><code>${escapeHtml(item.command_hint)}</code><button class="btn btn-secondary btn-sm copy-cmd-btn" type="button">${t("copyBtn")}</button></div>`
        : "";

      const card = document.createElement("article");
      card.className = `finding-item sev-${item.severity}`;
      card.innerHTML = `
        <div class="finding-head">
          <h4 class="finding-title">${escapeHtml(title)}</h4>
          <div class="badge-group">
            ${lineBadge}
            <span class="cat-badge">${escapeHtml(item.category)}</span>
            <span class="sev-badge badge-${item.severity}">${escapeHtml(sevMap[item.severity] || item.severity)}</span>
          </div>
        </div>
        <p class="finding-desc">${escapeHtml(desc)}</p>
        <div class="evidence-box">${escapeHtml(item.evidence)}</div>
        <div class="remediation-box">
          <div class="remediation-title">${t("remediationLabel")}</div>
          <div>${escapeHtml(rem)}</div>
          ${cmdHtml}
        </div>
      `;

      const copyBtn = card.querySelector(".copy-cmd-btn");
      if (copyBtn) {
        copyBtn.addEventListener("click", async () => {
          try {
            await navigator.clipboard.writeText(item.command_hint);
            copyBtn.textContent = t("copiedBtn");
            setTimeout(() => {
              copyBtn.textContent = t("copyBtn");
            }, 1500);
          } catch (_err) {
            copyBtn.textContent = item.command_hint;
          }
        });
      }
      els.findingsList.appendChild(card);
    });
  }

  function renderReport(report, explicitDiff) {
    state.currentReport = report;
    els.scoreValue.textContent = String(report.score);
    els.gradeBadge.textContent = `Grade ${report.grade}`;
    updateScoreRing(report.score);

    els.detectedModeText.textContent = `${t("detectedPrefix")} ${report.mode_detected.toUpperCase()} (${report.summary.total})`;
    els.countCritical.textContent = String(report.summary.critical || 0);
    els.countHigh.textContent = String(report.summary.high || 0);
    els.countMedium.textContent = String(report.summary.medium || 0);
    els.countLow.textContent = String(report.summary.low || 0);
    els.countInfo.textContent = String(report.summary.info || 0);

    els.exportJsonBtn.disabled = false;
    els.exportMdBtn.disabled = false;

    renderDiff(explicitDiff !== undefined ? explicitDiff : report.diff);
    renderSocketsTable(report.parsed_ports || [], report.socket_stats || {});
    renderLogInsights(report.log_stats);
    renderFindings(report.findings || []);
  }

  function getLocalHistory() {
    try {
      const raw = localStorage.getItem(LOCAL_HISTORY_KEY);
      const parsed = raw ? JSON.parse(raw) : [];
      return Array.isArray(parsed) ? parsed : [];
    } catch (_e) {
      return [];
    }
  }

  function saveLocalHistory(name, report) {
    try {
      const list = getLocalHistory();
      const prev = list[0] || null;
      let diff = null;
      if (window.NetShieldOffline && window.NetShieldOffline.computeAuditDiff) {
        diff = window.NetShieldOffline.computeAuditDiff(report, prev);
        if (diff) report.diff = diff;
      }
      list.unshift({
        id: Math.random().toString(36).slice(2, 10),
        name: name || "Untitled Audit",
        timestamp: new Date().toISOString(),
        mode_detected: report.mode_detected,
        score: report.score,
        grade: report.grade,
        summary: report.summary,
        report,
      });
      localStorage.setItem(LOCAL_HISTORY_KEY, JSON.stringify(list.slice(0, 30)));
      return diff;
    } catch (_e) {
      return null;
    }
  }

  async function runLiveScan() {
    els.liveScanBtn.disabled = true;
    els.runAuditBtn.disabled = true;
    setStatusKey("liveScanRunning");

    try {
      const res = await fetch("/api/collect/ports", { method: "POST" });
      const data = await res.json();
      if (!res.ok) {
        els.statusText.textContent = data.error || t("liveScanOfflineError");
        return;
      }
      els.auditInput.value = data.collection.enriched_output;
      els.auditMode.value = "ports";
      els.auditName.value = data.entry ? data.entry.name : `Live Scan (${data.collection.platform})`;
      renderReport(data.report, data.diff);
      saveLocalHistory(els.auditName.value, data.report);
      setStatusKey("liveScanDone");
      loadHistory();
    } catch (_err) {
      setStatusKey("liveScanOfflineError");
    } finally {
      els.liveScanBtn.disabled = false;
      els.runAuditBtn.disabled = false;
    }
  }

  async function runAudit() {
    const content = els.auditInput.value;
    if (!content.trim()) {
      setStatusKey("emptyInputError");
      return;
    }

    const name = els.auditName.value.trim();
    const mode = els.auditMode.value;
    els.runAuditBtn.disabled = true;
    setStatusKey("runningAudit");

    try {
      const res = await fetch("/api/audit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, mode, content }),
      });
      const data = await res.json();
      if (!res.ok) {
        els.statusText.textContent = data.error || "Audit failed";
        return;
      }
      renderReport(data.report, data.diff);
      saveLocalHistory(name, data.report);
      setStatusKey("auditDone");
      loadHistory();
    } catch (_err) {
      if (window.NetShieldOffline) {
        const offlineReport = window.NetShieldOffline.runAudit(content, mode, state.policy);
        const diff = saveLocalHistory(name, offlineReport);
        renderReport(offlineReport, diff);
        setStatusKey("auditDoneOffline");
        loadHistory();
      }
    } finally {
      els.runAuditBtn.disabled = false;
    }
  }

  async function loadPolicy() {
    try {
      const res = await fetch("/api/policy");
      if (res.ok) {
        const data = await res.json();
        if (data.policy) {
          state.policy = data.policy;
          localStorage.setItem(LOCAL_POLICY_KEY, JSON.stringify(state.policy));
          return;
        }
      }
    } catch (_err) {
      // Fallback to localStorage
    }
    try {
      const saved = localStorage.getItem(LOCAL_POLICY_KEY);
      if (saved) state.policy = JSON.parse(saved);
    } catch (_e) {}
  }

  async function savePolicyFromEditor() {
    let parsed;
    try {
      parsed = JSON.parse(els.policyEditor.value);
    } catch (_e) {
      els.policyStatusText.textContent = t("policyErrorMsg");
      return;
    }

    try {
      const res = await fetch("/api/policy", {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(parsed),
      });
      if (res.ok) {
        const data = await res.json();
        parsed = data.policy;
      }
    } catch (_err) {
      // Offline mode still saves locally
    }

    state.policy = parsed;
    try {
      localStorage.setItem(LOCAL_POLICY_KEY, JSON.stringify(parsed));
    } catch (_e) {}
    els.policyEditor.value = JSON.stringify(parsed, null, 2);
    els.policyStatusText.textContent = t("policySavedMsg");
    if (els.auditInput.value.trim()) {
      runAudit();
    }
  }

  async function loadSamples() {
    try {
      const res = await fetch("/api/samples");
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data.samples) && data.samples.length) {
          state.samples = data.samples;
        }
      }
    } catch (_err) {}
    renderSamples();
  }

  async function loadHistory() {
    let items = [];
    try {
      const res = await fetch("/api/history");
      if (res.ok) {
        const data = await res.json();
        items = data.history || [];
      } else {
        items = getLocalHistory();
      }
    } catch (_err) {
      items = getLocalHistory();
    }

    if (!items.length) {
      els.historyList.innerHTML = `<p class="muted-text">${escapeHtml(t("noHistory"))}</p>`;
      return;
    }
    els.historyList.innerHTML = "";
    items.forEach((entry) => {
      const div = document.createElement("div");
      div.className = "history-item";
      div.innerHTML = `
        <div class="history-item-top">
          <span>${escapeHtml(entry.name)}</span>
          <span>${entry.score}/100 (${escapeHtml(entry.grade)})</span>
        </div>
        <div class="history-meta">${escapeHtml(entry.mode_detected)} • ${entry.summary.total} findings</div>
      `;
      div.addEventListener("click", () => {
        renderReport(entry.report);
        els.historyDrawer.classList.add("hidden");
      });
      els.historyList.appendChild(div);
    });
  }

  function downloadFile(filename, text, mime) {
    const blob = new Blob([text], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function exportMarkdown(report) {
    const isAr = state.lang === "ar";
    const lines = [
      `# NetShield Auditor Report (${report.score}/100 - Grade ${report.grade})`,
      "",
      `- Mode: \`${report.mode_detected}\``,
      `- Total Findings: ${report.summary.total} (Critical: ${report.summary.critical}, High: ${report.summary.high}, Medium: ${report.summary.medium}, Low: ${report.summary.low}, Info: ${report.summary.info || 0})`,
      "",
      "## Findings",
      "",
    ];
    report.findings.forEach((f, i) => {
      lines.push(`### ${i + 1}. [${f.severity.toUpperCase()}] ${isAr ? f.title_ar : f.title_en}`);
      lines.push(`- **Description**: ${isAr ? f.description_ar : f.description_en}`);
      lines.push(`- **Evidence**: \`${f.evidence}\``);
      lines.push(`- **Remediation**: ${isAr ? f.remediation_ar : f.remediation_en}`);
      if (f.command_hint) {
        lines.push(`- **Suggested Command**: \`${f.command_hint}\``);
      }
      lines.push("");
    });
    return lines.join("\n");
  }

  // PWA Install & Service Worker
  window.addEventListener("beforeinstallprompt", (e) => {
    e.preventDefault();
    state.deferredInstallPrompt = e;
  });

  els.installAppBtn.addEventListener("click", async () => {
    if (state.deferredInstallPrompt) {
      state.deferredInstallPrompt.prompt();
      await state.deferredInstallPrompt.userChoice;
      state.deferredInstallPrompt = null;
    } else {
      els.installModal.classList.remove("hidden");
    }
  });

  els.closeInstallModalBtn.addEventListener("click", () => {
    els.installModal.classList.add("hidden");
  });

  els.installModal.addEventListener("click", (e) => {
    if (e.target === els.installModal) els.installModal.classList.add("hidden");
  });

  // Policy Modal
  els.policyBtn.addEventListener("click", async () => {
    await loadPolicy();
    els.policyEditor.value = JSON.stringify(state.policy, null, 2);
    els.policyStatusText.textContent = "";
    els.policyModal.classList.remove("hidden");
  });

  els.closePolicyModalBtn.addEventListener("click", () => {
    els.policyModal.classList.add("hidden");
  });

  els.policyModal.addEventListener("click", (e) => {
    if (e.target === els.policyModal) els.policyModal.classList.add("hidden");
  });

  els.savePolicyBtn.addEventListener("click", savePolicyFromEditor);

  els.resetPolicyBtn.addEventListener("click", () => {
    if (window.NetShieldOffline && window.NetShieldOffline.DEFAULT_POLICY) {
      els.policyEditor.value = JSON.stringify(window.NetShieldOffline.DEFAULT_POLICY, null, 2);
    }
  });

  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("/sw.js").catch(() => {});
    });
  }

  // Event bindings
  els.langToggle.addEventListener("click", () => {
    applyLanguage(state.lang === "ar" ? "en" : "ar");
  });

  els.liveScanBtn.addEventListener("click", runLiveScan);
  els.runAuditBtn.addEventListener("click", runAudit);

  els.clearInputBtn.addEventListener("click", () => {
    els.auditInput.value = "";
    setStatusKey("");
  });

  els.fileInput.addEventListener("change", async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    els.auditName.value = file.name;
    els.auditInput.value = await file.text();
  });

  els.dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    els.dropZone.classList.add("drag-over");
  });

  els.dropZone.addEventListener("dragleave", () => {
    els.dropZone.classList.remove("drag-over");
  });

  els.dropZone.addEventListener("drop", async (e) => {
    e.preventDefault();
    els.dropZone.classList.remove("drag-over");
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (!file) return;
    els.auditName.value = file.name;
    els.auditInput.value = await file.text();
  });

  els.severityFilter.addEventListener("change", () => {
    state.activeFilter = els.severityFilter.value;
    if (state.currentReport) renderFindings(state.currentReport.findings || []);
  });

  document.querySelectorAll(".sev-stat").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-filter");
      state.activeFilter = state.activeFilter === target ? "all" : target;
      els.severityFilter.value = state.activeFilter;
      if (state.currentReport) renderFindings(state.currentReport.findings || []);
    });
  });

  els.searchFindings.addEventListener("input", () => {
    state.searchQuery = els.searchFindings.value;
    if (state.currentReport) renderFindings(state.currentReport.findings || []);
  });

  els.exportJsonBtn.addEventListener("click", () => {
    if (!state.currentReport) return;
    downloadFile("netshield-audit-report.json", JSON.stringify(state.currentReport, null, 2), "application/json");
  });

  els.exportMdBtn.addEventListener("click", () => {
    if (!state.currentReport) return;
    downloadFile("netshield-audit-report.md", exportMarkdown(state.currentReport), "text/markdown");
  });

  els.historyBtn.addEventListener("click", () => {
    loadHistory();
    els.historyDrawer.classList.remove("hidden");
  });

  els.closeHistoryBtn.addEventListener("click", () => {
    els.historyDrawer.classList.add("hidden");
  });

  els.clearHistoryBtn.addEventListener("click", async () => {
    try {
      await fetch("/api/history", { method: "DELETE" });
    } catch (_err) {}
    try {
      localStorage.removeItem(LOCAL_HISTORY_KEY);
    } catch (_err) {}
    loadHistory();
  });

  applyLanguage("ar");
  loadPolicy();
  loadSamples();
})();
