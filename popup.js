document.addEventListener("DOMContentLoaded", () => {

  /* ── Show Email Shield badge if on a mail platform ── */
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const url = tabs[0]?.url || '';
    const isMailPlatform =
      url.includes('mail.google.com') ||
      url.includes('outlook.live.com') ||
      url.includes('outlook.office.com') ||
      url.includes('outlook.office365.com');
    if (isMailPlatform) {
      const badge = document.getElementById('email-badge');
      if (badge) badge.style.display = 'flex';
    }
  });

  /* ── Load stats from storage ── */

  chrome.storage.local.get(["logs"], (data) => {
    const logs = data.logs || [];

    const total   = logs.length;
    const threats = logs.filter(l => l.result === "malicious" || l.result === "suspicious").length;
    const safe    = logs.filter(l => l.result === "safe").length;

    document.getElementById("urls-scanned").innerText   = total;
    document.getElementById("threats-blocked").innerText = threats;
    document.getElementById("safe-count").innerText     = safe;

    renderActivityLog(logs.slice(0, 7));
  });

  /* ── Show current tab status ── */
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const tab = tabs[0];
    if (!tab || !tab.url || tab.url.startsWith("chrome://") || tab.url.startsWith("chrome-extension://")) {
      document.getElementById("status-title").innerText = "No page active";
      document.getElementById("stats").innerText = "Open a website to start scanning";
      return;
    }

    chrome.storage.local.get(["logs"], (data) => {
      const logs = data.logs || [];
      const match = logs.find(l => l.url === tab.url);

      if (match) {
        setStatusUI(match.result, tab.url);
      } else {
        document.getElementById("status-title").innerText = "Scanning Active";
        document.getElementById("stats").innerText = "Monitoring: " + truncate(tab.url, 38);
        setStatusChip("scanning");
      }
    });
  });

  /* ── Clear logs button ── */
  document.getElementById("clear-btn").addEventListener("click", () => {
    chrome.storage.local.set({ logs: [] }, () => {
      document.getElementById("urls-scanned").innerText   = "0";
      document.getElementById("threats-blocked").innerText = "0";
      document.getElementById("safe-count").innerText     = "0";
      document.getElementById("activity-log").innerHTML =
        `<div class="activity-empty">No recent activity</div>`;
      setStatusUI("safe", "");
    });
  });

  /* ══════════════════════════════════════════════
     MANUAL SCAN — handles URL or bare IP input
     ══════════════════════════════════════════════ */
  const scanInput  = document.getElementById("scan-input");
  const scanBtn    = document.getElementById("scan-btn");
  const scanResult = document.getElementById("scan-result");

  function normalizeInput(raw) {
    raw = raw.trim();
    if (!raw) return null;

    // Bare IP (e.g. 8.8.8.8) → wrap as http://
    if (/^\d{1,3}(\.\d{1,3}){3}(:\d+)?(\/.*)?$/.test(raw)) {
      return "http://" + raw;
    }
    // Already has a scheme
    if (/^https?:\/\//i.test(raw)) return raw;
    // Domain — prepend https://
    return "https://" + raw;
  }

  function runScan() {
    const normalized = normalizeInput(scanInput.value);
    if (!normalized) return;

    // Show scanning state
    scanResult.className = "scan-result scanning";
    scanResult.innerHTML = `<i class="fas fa-spinner fa-spin"></i> Scanning <span class="sr-url">${escapeHTML(normalized)}</span>…`;

    scanBtn.disabled = true;
    scanBtn.innerHTML = `<i class="fas fa-spinner fa-spin"></i>`;

    chrome.runtime.sendMessage({ action: "scanURL", url: normalized }, (response) => {
      scanBtn.disabled = false;
      scanBtn.innerHTML = `<i class="fas fa-bolt"></i>`;

      if (!response) {
        scanResult.className = "scan-result scan-error";
        scanResult.innerHTML = `<i class="fas fa-exclamation-circle"></i> Scan failed — try again`;
        return;
      }

      const { result, score, reasons } = response;

      const configMap = {
        safe:       { cls: "scan-safe",      icon: "fa-check-circle",      label: "SAFE",      msg: "No threats detected" },
        suspicious: { cls: "scan-suspicious", icon: "fa-exclamation-circle", label: "SUSPICIOUS", msg: "Proceed with caution" },
        malicious:  { cls: "scan-malicious",  icon: "fa-times-circle",       label: "MALICIOUS",  msg: "Threat detected — do not visit" }
      };
      const cfg = configMap[result] || configMap.safe;

      const reasonsHTML = reasons && reasons.length > 0
        ? `<ul class="sr-reasons">${reasons.map(r => `<li>${escapeHTML(r)}</li>`).join("")}</ul>`
        : "";

      scanResult.className = `scan-result ${cfg.cls}`;
      scanResult.innerHTML = `
        <div class="sr-header">
          <i class="fas ${cfg.icon}"></i>
          <div class="sr-info">
            <span class="sr-label">${cfg.label}</span>
            <span class="sr-msg">${cfg.msg}</span>
          </div>
          <span class="sr-score">Score: ${score}</span>
        </div>
        <div class="sr-target">${escapeHTML(normalized)}</div>
        ${reasonsHTML}
      `;
    });
  }

  scanBtn.addEventListener("click", runScan);
  scanInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") runScan();
  });

  /* ─────────────────────────────── helpers ──────────────────────────────── */

  function setStatusUI(result, url) {
    const titles = {
      safe:       "Site is Safe",
      suspicious: "Suspicious Site",
      malicious:  "Malicious Site Blocked"
    };
    const subtitles = {
      safe:       truncate(url, 40) || "Protection active",
      suspicious: "⚠ Proceed with caution",
      malicious:  "🚫 Access blocked for your protection"
    };

    document.getElementById("status-title").innerText = titles[result] || "Protection Active";
    document.getElementById("stats").innerText        = subtitles[result] || "";
    setStatusChip(result);
  }

  function setStatusChip(result) {
    const chip = document.getElementById("status-badge");
    const dot  = document.querySelector(".pulse-dot");
    const ring = document.querySelector(".pulse-ring");

    const map = {
      safe:      { label: "SAFE",     cls: "chip-safe",     color: "var(--accent-safe)" },
      suspicious:{ label: "WARNING",  cls: "chip-warning",  color: "var(--accent-warning)" },
      malicious: { label: "BLOCKED",  cls: "chip-danger",   color: "var(--accent-danger)" },
      scanning:  { label: "SCANNING", cls: "chip-scanning", color: "#64748b" }
    };

    const config = map[result] || map.scanning;
    chip.className = `status-chip ${config.cls}`;
    chip.innerText = config.label;
    if (dot)  dot.style.backgroundColor  = config.color;
    if (ring) ring.style.backgroundColor = config.color;
  }

  function renderActivityLog(logs) {
    const container = document.getElementById("activity-log");
    if (!logs || logs.length === 0) {
      container.innerHTML = `<div class="activity-empty">No recent activity</div>`;
      return;
    }

    container.innerHTML = logs.map(entry => {
      const icon = entry.result === "safe"      ? "✅" :
                   entry.result === "suspicious" ? "⚠️" : "🚫";
      const cls  = `log-chip log-${entry.result}`;
      const host = (() => {
        try { return new URL(entry.url).hostname; } catch { return entry.url; }
      })();
      return `
        <div class="log-entry">
          <span class="log-icon">${icon}</span>
          <div class="log-info">
            <span class="log-host">${escapeHTML(host)}</span>
            <span class="log-time">${entry.time || ""}</span>
          </div>
          <span class="${cls}">${entry.result.toUpperCase()}</span>
        </div>`;
    }).join("");
  }

  function truncate(str, max) {
    if (!str) return "";
    return str.length > max ? str.slice(0, max) + "…" : str;
  }

  function escapeHTML(str) {
    return String(str)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }
});