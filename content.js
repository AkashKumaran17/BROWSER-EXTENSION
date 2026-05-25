/* ============================================================
   BrowserGuard — Content Script v2.1
   Safe    → nothing
   Suspicious → yellow warning overlay (Go Back / Continue)
   Malicious  → red danger overlay (Go Back / Close Tab — NO proceed)
   ============================================================ */

(function () {
  if (window.__bgGuardInjected) return;
  window.__bgGuardInjected = true;

  chrome.runtime.onMessage.addListener((message) => {
    if (message.action === "showWarning") {
      showWarningOverlay(message.url, message.reasons || []);
    }
    if (message.action === "showDanger") {
      showDangerOverlay(message.url, message.reasons || []);
    }
    // "safe" → do nothing at all
  });

  /* ──────────────────────────────────────────────
     SUSPICIOUS — Yellow Warning Overlay
     User can go back OR continue at their own risk
     ────────────────────────────────────────────── */
  function showWarningOverlay(url, reasons) {
    if (document.getElementById("__bg_host")) return;

    const host = document.createElement("div");
    host.id = "__bg_host";
    host.style.cssText = "position:fixed;inset:0;z-index:2147483647;pointer-events:none;";
    document.documentElement.appendChild(host);

    const shadow = host.attachShadow({ mode: "open" });

    const reasonsHTML = reasons.length > 0
      ? reasons.map(r => `<li><span class="icon">⚠</span>${escapeHTML(r)}</li>`).join("")
      : `<li><span class="icon">⚠</span>Suspicious URL pattern detected</li>`;

    shadow.innerHTML = `
      <style>
        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

        .overlay {
          position: fixed; inset: 0;
          background: rgba(0,0,0,0.7);
          backdrop-filter: blur(6px);
          display: flex; align-items: center; justify-content: center;
          pointer-events: all;
          animation: fadeIn 0.2s ease;
        }
        @keyframes fadeIn { from { opacity:0 } to { opacity:1 } }

        .card {
          background: #1c1508;
          border: 1.5px solid rgba(245,166,35,0.45);
          border-radius: 20px;
          padding: 38px 44px;
          max-width: 520px; width: 92vw;
          color: #f5f5f4;
          font-family: system-ui, -apple-system, 'Segoe UI', sans-serif;
          box-shadow:
            0 0 0 1px rgba(245,166,35,0.08),
            0 0 60px rgba(245,130,0,0.18),
            0 32px 64px rgba(0,0,0,0.8);
          animation: slideUp 0.32s cubic-bezier(0.16,1,0.3,1);
          position: relative;
          text-align: center;
        }
        @keyframes slideUp {
          from { transform: translateY(28px); opacity: 0; }
          to   { transform: translateY(0);    opacity: 1; }
        }

        /* Icon ring */
        .icon-ring {
          width: 82px; height: 82px;
          background: rgba(245,166,35,0.1);
          border-radius: 50%;
          display: flex; align-items: center; justify-content: center;
          margin: 0 auto 20px;
          font-size: 38px;
          border: 2px solid rgba(245,166,35,0.25);
          box-shadow: 0 0 0 12px rgba(245,166,35,0.05);
          animation: warnPulse 2.5s ease-in-out infinite;
        }
        @keyframes warnPulse {
          0%,100% { box-shadow: 0 0 0 10px rgba(245,166,35,0.05); }
          50%     { box-shadow: 0 0 0 20px rgba(245,166,35,0.01); }
        }

        .badge {
          display: inline-flex; align-items: center; gap: 6px;
          background: rgba(245,166,35,0.15);
          color: #fbbf24;
          font-size: 11px; font-weight: 700; letter-spacing: 1px;
          text-transform: uppercase;
          padding: 4px 12px; border-radius: 20px;
          border: 1px solid rgba(245,166,35,0.3);
          margin-bottom: 14px;
        }

        h2 { font-size: 24px; font-weight: 800; color: #fef3c7; margin-bottom: 8px; letter-spacing: -0.3px; }
        .sub { font-size: 13.5px; color: #a8a29e; margin-bottom: 22px; line-height: 1.5; }

        .url-box {
          background: rgba(0,0,0,0.35);
          border: 1px solid rgba(255,255,255,0.07);
          border-radius: 10px; padding: 11px 14px;
          font-family: monospace; font-size: 12px;
          color: #e7e5e4; word-break: break-all;
          margin-bottom: 20px; text-align: left;
        }

        .reasons-box {
          background: rgba(245,166,35,0.05);
          border: 1px solid rgba(245,166,35,0.18);
          border-radius: 12px; padding: 14px 18px;
          margin-bottom: 26px; text-align: left;
        }
        .reasons-title {
          font-size: 11px; font-weight: 600;
          color: #78716c; text-transform: uppercase;
          letter-spacing: 0.8px; margin-bottom: 10px;
        }
        ul { list-style: none; }
        li {
          display: flex; align-items: flex-start; gap: 10px;
          font-size: 13.5px; color: #e7e5e4;
          margin-bottom: 8px; line-height: 1.4;
        }
        li:last-child { margin-bottom: 0; }
        .icon { color: #f59e0b; font-size: 15px; flex-shrink: 0; margin-top: 1px; }

        .actions { display: flex; gap: 12px; }

        .btn {
          flex: 1; padding: 13px 16px;
          border-radius: 10px;
          font-size: 14px; font-weight: 600;
          cursor: pointer; border: none;
          transition: all 0.18s ease;
          display: flex; align-items: center; justify-content: center; gap: 8px;
          font-family: inherit;
        }

        .btn-back {
          background: #f59e0b; color: #1c0f00;
          box-shadow: 0 4px 16px rgba(245,158,11,0.35);
        }
        .btn-back:hover {
          background: #d97706;
          transform: translateY(-2px);
          box-shadow: 0 8px 24px rgba(245,158,11,0.45);
        }

        .btn-proceed {
          background: transparent; color: #78716c;
          border: 1px solid #44403c;
        }
        .btn-proceed:hover { background: #292524; color: #e7e5e4; }

        .close-btn {
          position: absolute; top: 14px; right: 16px;
          background: transparent; border: none;
          color: #57534e; font-size: 20px; cursor: pointer; line-height:1;
          transition: color 0.15s;
        }
        .close-btn:hover { color: #fbbf24; }
      </style>

      <div class="overlay" id="overlay">
        <div class="card">
          <button class="close-btn" id="closeBtn" title="Dismiss">✕</button>

          <div class="icon-ring">⚠️</div>
          <div class="badge">⚠ BrowserGuard — Caution</div>
          <h2>Suspicious Site Detected</h2>
          <p class="sub">This site shows signs of suspicious activity.<br>Proceed with caution or go back to safety.</p>

          <div class="url-box">${escapeHTML(url)}</div>

          <div class="reasons-box">
            <div class="reasons-title">Why this was flagged</div>
            <ul>${reasonsHTML}</ul>
          </div>

          <div class="actions">
            <button class="btn btn-back" id="backBtn">← Go Back to Safety</button>
            <button class="btn btn-proceed" id="proceedBtn">Continue Anyway</button>
          </div>
        </div>
      </div>
    `;

    shadow.getElementById("backBtn").addEventListener("click", () => {
      history.back();
      removeOverlay(host);
    });

    // KEY FIX: register bypass BEFORE dismissing so background won't re-intercept
    shadow.getElementById("proceedBtn").addEventListener("click", () => {
      chrome.runtime.sendMessage({ action: "bypassURL", url }, () => {
        removeOverlay(host);
      });
    });
    shadow.getElementById("closeBtn").addEventListener("click", () => removeOverlay(host));
    shadow.getElementById("overlay").addEventListener("click", (e) => {
      if (e.target.id === "overlay") removeOverlay(host);
    });
  }

  /* ──────────────────────────────────────────────
     MALICIOUS — Red Danger Overlay
     NO "Proceed Anyway". Only "Go Back" or close tab.
     ────────────────────────────────────────────── */
  function showDangerOverlay(url, reasons) {
    if (document.getElementById("__bg_host")) return;

    const host = document.createElement("div");
    host.id = "__bg_host";
    host.style.cssText = "position:fixed;inset:0;z-index:2147483647;pointer-events:none;";
    document.documentElement.appendChild(host);

    const shadow = host.attachShadow({ mode: "open" });

    const reasonsHTML = reasons.length > 0
      ? reasons.map(r => `<li><span class="icon">✖</span>${escapeHTML(r)}</li>`).join("")
      : `<li><span class="icon">✖</span>Malicious site detected</li>`;

    shadow.innerHTML = `
      <style>
        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

        .overlay {
          position: fixed; inset: 0;
          background: rgba(0,0,0,0.85);
          backdrop-filter: blur(8px);
          display: flex; align-items: center; justify-content: center;
          pointer-events: all;
          animation: fadeIn 0.2s ease;
        }
        @keyframes fadeIn { from { opacity:0 } to { opacity:1 } }

        .card {
          background: #120000;
          border: 1.5px solid rgba(255,59,59,0.5);
          border-radius: 20px;
          padding: 38px 44px;
          max-width: 540px; width: 92vw;
          color: #f5f5f4;
          font-family: system-ui, -apple-system, 'Segoe UI', sans-serif;
          box-shadow:
            0 0 0 1px rgba(255,59,59,0.08),
            0 0 80px rgba(255,20,20,0.22),
            0 32px 64px rgba(0,0,0,0.9);
          animation: slideUp 0.32s cubic-bezier(0.16,1,0.3,1);
          position: relative;
          text-align: center;
        }
        @keyframes slideUp {
          from { transform: translateY(28px); opacity:0; }
          to   { transform: translateY(0);    opacity:1; }
        }

        /* Pulsing rings */
        .icon-wrap {
          position: relative; width: 96px; height: 96px;
          margin: 0 auto 20px;
          display: flex; align-items: center; justify-content: center;
        }
        .ring {
          position: absolute; border-radius: 50%;
          border: 2px solid rgba(255,59,59,0.4);
          animation: ringExpand 2.4s ease-out infinite;
        }
        .ring-1 { width:100%; height:100%; animation-delay:0s; }
        .ring-2 { width:140%; height:140%; left:-20%; top:-20%; animation-delay:0.55s; }
        .ring-3 { width:180%; height:180%; left:-40%; top:-40%; animation-delay:1.1s; }
        @keyframes ringExpand {
          0%   { opacity:0.6; transform:scale(0.85); }
          100% { opacity:0;   transform:scale(1.15); }
        }

        .icon-center {
          width:76px; height:76px;
          background: rgba(255,59,59,0.12);
          border-radius: 50%;
          display: flex; align-items: center; justify-content: center;
          font-size: 34px; z-index:1;
          border: 2px solid rgba(255,59,59,0.35);
          box-shadow:
            0 0 0 8px rgba(255,59,59,0.06),
            0 0 40px rgba(255,20,20,0.4);
          animation: centerPulse 2s ease-in-out infinite;
        }
        @keyframes centerPulse {
          0%,100% { box-shadow: 0 0 0 8px rgba(255,59,59,0.06), 0 0 40px rgba(255,20,20,0.4); }
          50%     { box-shadow: 0 0 0 16px rgba(255,59,59,0.02), 0 0 60px rgba(255,20,20,0.6); }
        }

        .badge {
          display: inline-flex; align-items: center; gap: 6px;
          background: rgba(255,59,59,0.12);
          color: #ff6b6b;
          font-size: 11px; font-weight: 700; letter-spacing: 1px;
          text-transform: uppercase;
          padding: 4px 12px; border-radius: 20px;
          border: 1px solid rgba(255,59,59,0.3);
          margin-bottom: 14px;
        }

        h2 { font-size: 26px; font-weight: 800; color: #ffe0e0; margin-bottom: 8px; letter-spacing: -0.4px; }
        .sub { font-size: 14px; color: #a07070; margin-bottom: 22px; line-height: 1.5; }

        .url-box {
          background: rgba(0,0,0,0.45);
          border: 1px solid rgba(255,59,59,0.15);
          border-radius: 10px; padding: 11px 14px;
          font-family: monospace; font-size: 12px;
          color: #e7e5e4; word-break: break-all;
          margin-bottom: 20px; text-align: left;
        }

        .reasons-box {
          background: rgba(255,59,59,0.04);
          border: 1px solid rgba(255,59,59,0.18);
          border-radius: 12px; padding: 14px 18px;
          margin-bottom: 26px; text-align: left;
        }
        .reasons-title {
          font-size: 11px; font-weight: 600;
          color: #7a4040; text-transform: uppercase;
          letter-spacing: 0.8px; margin-bottom: 10px;
        }
        ul { list-style: none; }
        li {
          display: flex; align-items: flex-start; gap: 10px;
          font-size: 13.5px; color: #e7e5e4;
          margin-bottom: 8px; line-height: 1.4;
        }
        li:last-child { margin-bottom: 0; }
        .icon { color: #ff4444; font-size: 14px; flex-shrink: 0; margin-top: 2px; font-weight:700; }

        .actions { display: flex; gap: 12px; }

        .btn {
          flex: 1; padding: 14px 16px;
          border-radius: 10px;
          font-size: 14px; font-weight: 600;
          cursor: pointer; border: none;
          transition: all 0.18s ease;
          display: flex; align-items: center; justify-content: center; gap: 8px;
          font-family: inherit;
        }

        /* "Go Back" — safe green */
        .btn-back {
          background: rgba(16,217,142,0.1);
          color: #10d98e;
          border: 1.5px solid rgba(16,217,142,0.3);
          box-shadow: 0 4px 16px rgba(16,217,142,0.1);
        }
        .btn-back:hover {
          background: rgba(16,217,142,0.18);
          transform: translateY(-2px);
          box-shadow: 0 8px 24px rgba(16,217,142,0.2);
        }

        /* "Close Tab" — red exit */
        .btn-exit {
          background: rgba(255,59,59,0.1);
          color: #ff6b6b;
          border: 1.5px solid rgba(255,59,59,0.3);
        }
        .btn-exit:hover {
          background: rgba(255,59,59,0.18);
          transform: translateY(-2px);
        }

        /* Danger strip at top */
        .danger-strip {
          position: absolute; top: 0; left: 0; right: 0; height: 4px;
          background: linear-gradient(90deg, #ff1a1a, #ff6b6b, #ff1a1a);
          border-radius: 20px 20px 0 0;
          animation: stripPulse 1.5s ease-in-out infinite;
        }
        @keyframes stripPulse {
          0%,100% { opacity:0.7; }
          50% { opacity:1; }
        }
      </style>

      <div class="overlay" id="overlay">
        <div class="card">
          <div class="danger-strip"></div>

          <div class="icon-wrap">
            <div class="ring ring-1"></div>
            <div class="ring ring-2"></div>
            <div class="ring ring-3"></div>
            <div class="icon-center">🛡️</div>
          </div>

          <div class="badge">🚫 THREAT BLOCKED — BrowserGuard</div>
          <h2>Malicious Site Blocked</h2>
          <p class="sub">BrowserGuard has detected a serious threat on this page.<br>Do <strong>not</strong> proceed — your safety is at risk.</p>

          <div class="url-box">${escapeHTML(url)}</div>

          <div class="reasons-box">
            <div class="reasons-title">⚠ Identified Threats</div>
            <ul>${reasonsHTML}</ul>
          </div>

          <div class="actions">
            <button class="btn btn-back" id="backBtn">🛡 Go Back to Safety</button>
            <button class="btn btn-exit" id="exitBtn">✕ Close Tab</button>
          </div>
        </div>
      </div>
    `;

    shadow.getElementById("backBtn").addEventListener("click", () => {
      history.back();
      removeOverlay(host);
    });

    shadow.getElementById("exitBtn").addEventListener("click", () => {
      window.close();
      // Fallback if window.close() is blocked
      history.back();
      removeOverlay(host);
    });

    // Block clicking outside — malicious overlay should NOT be dismissible
    // (intentionally no outside-click handler)
  }

  function removeOverlay(host) {
    if (host && host.parentNode) host.parentNode.removeChild(host);
    window.__bgGuardInjected = false;
  }

  function escapeHTML(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }
})();