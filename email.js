/* ============================================================
   BrowserGuard — Email Phishing Detection Module v1.0
   Platforms : Gmail (mail.google.com)
               Outlook Web (outlook.live.com / .office.com / .office365.com)

   Behaviour :
     • Inbox view  → lightweight dot on suspicious/malicious rows
     • Email open  → deep scan of all links, inline badges + summary banner
   ============================================================ */

(function () {
  'use strict';

  /* ── Prevent double-injection ── */
  if (window.__bgEmailGuard) return;
  window.__bgEmailGuard = true;

  /* ══════════════════════════════════════════════════════════════
     PLATFORM DETECTION
     ══════════════════════════════════════════════════════════════ */
  const HOST = location.hostname;
  const PLATFORM =
    HOST === 'mail.google.com'              ? 'gmail'   :
    HOST.includes('outlook.live.com')       ? 'outlook' :
    HOST.includes('outlook.office.com')     ? 'outlook' :
    HOST.includes('outlook.office365.com')  ? 'outlook' : null;

  if (!PLATFORM) return;
  console.log('[BrowserGuard Email] Active on:', PLATFORM);

  /* ══════════════════════════════════════════════════════════════
     SELECTORS — platform-specific DOM targets
     ══════════════════════════════════════════════════════════════ */
  const SEL = {
    gmail: {
      body:       '.ii.gt .a3s.aiL, .a3s.aiL',
      inboxRow:   '.zA',
      rowSubject: '.y6 span, .bog',
    },
    outlook: {
      body:       '[class*="ReadingPane"] [role="document"], [id*="UniqueMessageBody"], [class*="readingContent"] [role="document"]',
      inboxRow:   '[role="option"][class*="ms-List-cell"], [class*="customScrollBar"] [role="option"]',
      rowSubject: '[class*="subject"], [class*="Subject"]',
    },
  }[PLATFORM];

  /* ══════════════════════════════════════════════════════════════
     STATE
     ══════════════════════════════════════════════════════════════ */
  const scannedBodies  = new WeakSet();
  const scannedRows    = new WeakSet();
  let   debounceTimer  = null;
  const BANNER_ID      = '__bg_email_banner';
  const STYLES_ID      = '__bg_email_styles';
  const MAX_LINKS_DEEP = 30;   // max links deep-scanned per email (VT quota)
  const CONCURRENCY    = 4;    // parallel VT requests

  /* ══════════════════════════════════════════════════════════════
     GLOBAL STYLES (injected once)
     ══════════════════════════════════════════════════════════════ */
  function injectStyles() {
    if (document.getElementById(STYLES_ID)) return;
    const s = document.createElement('style');
    s.id = STYLES_ID;
    s.textContent = `
      @keyframes bg-blink {
        0%,100% { opacity:1; transform:scale(1); }
        50%     { opacity:0.4; transform:scale(0.75); }
      }
      @keyframes bg-scan-pulse {
        0%,100% { opacity:0.75; }
        50%     { opacity:1; }
      }
      @keyframes bg-banner-in {
        from { opacity:0; transform:translateY(-6px); }
        to   { opacity:1; transform:translateY(0); }
      }
      .bg-link-badge {
        display: inline-flex !important;
        align-items: center !important;
        gap: 3px !important;
        border-radius: 4px !important;
        padding: 1px 6px !important;
        font-size: 10px !important;
        font-weight: 700 !important;
        letter-spacing: 0.6px !important;
        text-transform: uppercase !important;
        font-family: system-ui,-apple-system,sans-serif !important;
        vertical-align: middle !important;
        margin-left: 5px !important;
        cursor: default !important;
        white-space: nowrap !important;
        line-height: 16px !important;
        user-select: none !important;
        text-decoration: none !important;
        transition: opacity 0.15s !important;
        position: relative !important;
        z-index: 1 !important;
      }
      .bg-link-badge:hover { opacity: 0.8 !important; }
      .bg-inbox-dot {
        display: inline-block !important;
        width: 8px !important; height: 8px !important;
        border-radius: 50% !important;
        margin-left: 6px !important;
        vertical-align: middle !important;
        flex-shrink: 0 !important;
        cursor: default !important;
      }
      #${BANNER_ID} {
        all: initial;
        display: block !important;
        margin: 0 0 14px 0 !important;
        font-family: system-ui,-apple-system,sans-serif !important;
        font-size: 13px !important;
        animation: bg-banner-in 0.3s ease !important;
      }
      #${BANNER_ID} .bg-banner-wrap {
        display: flex !important;
        align-items: center !important;
        gap: 12px !important;
        padding: 11px 14px !important;
        border-radius: 10px !important;
        box-shadow: 0 2px 12px rgba(0,0,0,0.12) !important;
      }
      #${BANNER_ID} .bg-banner-icon { font-size: 20px; flex-shrink: 0; }
      #${BANNER_ID} .bg-banner-body { flex: 1; min-width: 0; }
      #${BANNER_ID} .bg-banner-title {
        font-weight: 700 !important;
        font-size: 13px !important;
        display: block !important;
        margin-bottom: 4px !important;
      }
      #${BANNER_ID} .bg-banner-stats {
        display: flex !important;
        flex-wrap: wrap !important;
        gap: 6px !important;
      }
      #${BANNER_ID} .bg-stat {
        font-size: 11px !important;
        font-weight: 600 !important;
        padding: 2px 8px !important;
        border-radius: 10px !important;
      }
      #${BANNER_ID} .bg-badge-safe  { background:rgba(16,217,142,0.15) !important; color:#0aa86a !important; }
      #${BANNER_ID} .bg-badge-warn  { background:rgba(245,166,35,0.15) !important; color:#b87b0a !important; }
      #${BANNER_ID} .bg-badge-bad   { background:rgba(255,59,59,0.15) !important;  color:#c91a1a !important; }
      #${BANNER_ID} .bg-badge-total { background:rgba(120,130,150,0.12) !important; color:#666 !important; }
      #${BANNER_ID} .bg-banner-close {
        background: transparent !important; border: none !important;
        cursor: pointer !important; font-size: 16px !important;
        opacity: 0.45 !important; padding: 4px 6px !important;
        border-radius: 4px !important; flex-shrink: 0 !important;
        transition: opacity 0.15s !important; color: inherit !important;
      }
      #${BANNER_ID} .bg-banner-close:hover { opacity: 0.9 !important; }
    `;
    document.head.appendChild(s);
  }

  /* ══════════════════════════════════════════════════════════════
     COMMUNICATE WITH BACKGROUND (scanURL)
     ══════════════════════════════════════════════════════════════ */
  function scanURL(url) {
    return new Promise(resolve => {
      try {
        chrome.runtime.sendMessage({ action: 'scanURL', url }, res => {
          if (chrome.runtime.lastError) {
            resolve({ result: 'safe', score: 0, reasons: [] });
          } else {
            resolve(res || { result: 'safe', score: 0, reasons: [] });
          }
        });
      } catch {
        resolve({ result: 'safe', score: 0, reasons: [] });
      }
    });
  }

  /* ── Concurrent batch scanner ── */
  async function batchScan(urls) {
    const results = new Array(urls.length);
    let idx = 0;
    async function worker() {
      while (idx < urls.length) {
        const i = idx++;
        results[i] = await scanURL(urls[i]);
      }
    }
    await Promise.all(
      Array.from({ length: Math.min(CONCURRENCY, urls.length) }, worker)
    );
    return results;
  }

  /* ══════════════════════════════════════════════════════════════
     URL UTILITIES
     ══════════════════════════════════════════════════════════════ */
  /* Unwrap Gmail/Outlook redirect wrappers */
  function unwrapURL(href) {
    try {
      const u = new URL(href);
      // Gmail: https://www.google.com/url?q=<real>
      if (u.hostname === 'www.google.com' && u.pathname === '/url') {
        const q = u.searchParams.get('q');
        if (q && (q.startsWith('http://') || q.startsWith('https://'))) return q;
      }
      // Outlook SafeLinks: https://safelinks.protection.outlook.com/?url=<real>
      if (u.hostname.includes('safelinks.protection.outlook.com')) {
        const raw = u.searchParams.get('url');
        if (raw) return decodeURIComponent(raw);
      }
    } catch {}
    return href;
  }

  function extractLinks(el) {
    return [...el.querySelectorAll('a[href]')]
      .map(a => ({ el: a, url: unwrapURL(a.href) }))
      .filter(({ url }) =>
        (url.startsWith('http://') || url.startsWith('https://')) &&
        !url.includes(location.hostname)
      );
  }

  /* ══════════════════════════════════════════════════════════════
     INLINE LINK BADGE
     ══════════════════════════════════════════════════════════════ */
  const BADGE_CFG = {
    safe:       { bg: 'rgba(16,217,142,0.14)', color: '#0aa86a', border: 'rgba(16,217,142,0.35)', icon: '✓', text: 'SAFE' },
    suspicious: { bg: 'rgba(245,166,35,0.14)',  color: '#b87b0a', border: 'rgba(245,166,35,0.35)',  icon: '⚠', text: 'WARN' },
    malicious:  { bg: 'rgba(255,59,59,0.14)',   color: '#c91a1a', border: 'rgba(255,59,59,0.35)',   icon: '✕', text: 'RISK' },
  };

  function annotateLinkInline(linkEl, realUrl, result) {
    if (linkEl.dataset.bgDone === '1') return;
    linkEl.dataset.bgDone = '1';

    const cfg = BADGE_CFG[result.result] || BADGE_CFG.safe;

    /* Color the anchor */
    linkEl.style.setProperty('color',                   cfg.color,   'important');
    linkEl.style.setProperty('text-decoration',         'underline', 'important');
    linkEl.style.setProperty('text-underline-offset',   '2px',       'important');
    linkEl.style.setProperty('text-decoration-color',   cfg.color,   'important');

    /* Badge */
    const badge = document.createElement('span');
    badge.className = 'bg-link-badge';
    badge.style.cssText = `
      background: ${cfg.bg} !important;
      color: ${cfg.color} !important;
      border: 1px solid ${cfg.border} !important;
    `;
    const tip = result.reasons.length
      ? '🛡 BrowserGuard:\n' + result.reasons.join('\n')
      : '🛡 BrowserGuard: No threats detected';
    badge.title = tip;
    badge.textContent = `${cfg.icon} ${cfg.text}`;

    /* Show real URL on hover for wrapped links */
    if (realUrl !== linkEl.href) {
      linkEl.title = `Real URL: ${realUrl}`;
    }

    linkEl.insertAdjacentElement('afterend', badge);
  }

  /* ══════════════════════════════════════════════════════════════
     SUMMARY BANNER
     ══════════════════════════════════════════════════════════════ */
  function removeBanner() {
    document.getElementById(BANNER_ID)?.remove();
  }

  function showScanningBanner(refEl, count) {
    removeBanner();
    const banner = document.createElement('div');
    banner.id = BANNER_ID;
    banner.innerHTML = `
      <div class="bg-banner-wrap" style="
        background: rgba(100,116,139,0.1);
        border: 1px solid rgba(100,116,139,0.22);
        animation: bg-scan-pulse 1.5s ease-in-out infinite;
        color: #64748b;
      ">
        <span class="bg-banner-icon">🔍</span>
        <div class="bg-banner-body">
          <span class="bg-banner-title">BrowserGuard — Email Scan</span>
          <span style="font-size:12px;">Scanning ${count} link${count !== 1 ? 's' : ''} for phishing &amp; threats…</span>
        </div>
      </div>
    `;
    refEl.parentNode?.insertBefore(banner, refEl);
  }

  function showResultBanner(refEl, counts, total) {
    removeBanner();
    const hasM = counts.malicious > 0;
    const hasS = counts.suspicious > 0;
    const level = hasM ? 'malicious' : hasS ? 'suspicious' : 'safe';

    const levelCfg = {
      safe:       { icon: '🛡', title: 'Email looks Clean',          bg: 'rgba(16,217,142,0.08)',  border: 'rgba(16,217,142,0.25)', color: '#0aa86a' },
      suspicious: { icon: '⚠️', title: 'Suspicious Links Detected',  bg: 'rgba(245,166,35,0.10)',  border: 'rgba(245,166,35,0.28)', color: '#b87b0a' },
      malicious:  { icon: '🚨', title: 'MALICIOUS Links Found!',      bg: 'rgba(255,59,59,0.11)',   border: 'rgba(255,59,59,0.3)',   color: '#c91a1a' },
    }[level];

    const banner = document.createElement('div');
    banner.id = BANNER_ID;
    banner.innerHTML = `
      <div class="bg-banner-wrap" style="
        background:${levelCfg.bg};
        border:1px solid ${levelCfg.border};
        color:${levelCfg.color};
      ">
        <span class="bg-banner-icon">${levelCfg.icon}</span>
        <div class="bg-banner-body">
          <span class="bg-banner-title" style="color:${levelCfg.color};">${levelCfg.title}</span>
          <div class="bg-banner-stats">
            <span class="bg-stat bg-badge-safe">✓ ${counts.safe} Safe</span>
            ${counts.suspicious > 0 ? `<span class="bg-stat bg-badge-warn">⚠ ${counts.suspicious} Suspicious</span>` : ''}
            ${counts.malicious  > 0 ? `<span class="bg-stat bg-badge-bad">✕ ${counts.malicious} Malicious</span>`   : ''}
            <span class="bg-stat bg-badge-total">${total} links scanned</span>
          </div>
        </div>
        <button class="bg-banner-close" title="Dismiss" onclick="document.getElementById('${BANNER_ID}')?.remove()">✕</button>
      </div>
    `;
    refEl.parentNode?.insertBefore(banner, refEl);
  }

  /* ══════════════════════════════════════════════════════════════
     DEEP SCAN — full email body
     ══════════════════════════════════════════════════════════════ */
  async function deepScanEmail(bodyEl) {
    if (scannedBodies.has(bodyEl)) return;
    scannedBodies.add(bodyEl);

    const links = extractLinks(bodyEl).slice(0, MAX_LINKS_DEEP);
    if (links.length === 0) return;

    showScanningBanner(bodyEl, links.length);

    const urls    = links.map(l => l.url);
    const results = await batchScan(urls);

    const counts = { safe: 0, suspicious: 0, malicious: 0 };
    links.forEach(({ el, url }, i) => {
      const r = results[i];
      counts[r.result] = (counts[r.result] || 0) + 1;
      annotateLinkInline(el, url, r);
    });

    showResultBanner(bodyEl, counts, links.length);
    console.log('[BrowserGuard Email] Deep scan done:', counts);
  }

  /* ══════════════════════════════════════════════════════════════
     LIGHTWEIGHT INBOX ROW SCAN
     ══════════════════════════════════════════════════════════════ */
  async function scanInboxRow(rowEl) {
    if (scannedRows.has(rowEl)) return;
    scannedRows.add(rowEl);

    const links = extractLinks(rowEl);
    if (links.length === 0) return;

    /* Scan just the first unique external link — lightweight */
    const result = await scanURL(links[0].url);
    if (result.result === 'safe') return;

    /* Inject small colored dot next to subject */
    const subjectEl = rowEl.querySelector(SEL.rowSubject);
    if (!subjectEl) return;

    if (subjectEl.querySelector('.bg-inbox-dot')) return; // already injected

    const dot = document.createElement('span');
    dot.className = 'bg-inbox-dot';
    const isM = result.result === 'malicious';
    dot.style.cssText = `
      background: ${isM ? '#c91a1a' : '#b87b0a'} !important;
      animation: ${isM ? 'bg-blink 1.2s ease-in-out infinite' : 'none'} !important;
      box-shadow: 0 0 0 2px ${isM ? 'rgba(201,26,26,0.25)' : 'rgba(184,123,10,0.25)'} !important;
    `;
    dot.title = `🛡 BrowserGuard: ${result.result.toUpperCase()}\n${result.reasons.slice(0, 3).join('\n')}`;
    subjectEl.appendChild(dot);
  }

  /* ══════════════════════════════════════════════════════════════
     FIND EMAIL BODY (platform-specific)
     ══════════════════════════════════════════════════════════════ */
  function getEmailBody() {
    for (const sel of SEL.body.split(',')) {
      const el = document.querySelector(sel.trim());
      if (el) return el;
    }
    return null;
  }

  /* ══════════════════════════════════════════════════════════════
     MAIN PAGE SCAN — debounced, called on DOM changes
     ══════════════════════════════════════════════════════════════ */
  function scanPage() {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(async () => {

      /* 1 ── Deep scan open email */
      const body = getEmailBody();
      if (body && !scannedBodies.has(body)) {
        deepScanEmail(body);
      }

      /* 2 ── Lightweight inbox scan (visible rows only) */
      if (SEL.inboxRow) {
        const rows = [...document.querySelectorAll(SEL.inboxRow)].filter(el => {
          const r = el.getBoundingClientRect();
          return r.top >= 0 && r.top < window.innerHeight;
        }).slice(0, 8); // limit to 8 visible rows

        for (const row of rows) {
          scanInboxRow(row);
        }
      }

    }, 700); // 700ms debounce — avoids thrashing during Gmail animations
  }

  /* ══════════════════════════════════════════════════════════════
     INIT — MutationObserver + URL change watcher
     ══════════════════════════════════════════════════════════════ */
  function init() {
    injectStyles();

    /* Initial scan after page settles */
    setTimeout(scanPage, 1200);

    /* Watch DOM mutations (Gmail/Outlook are SPAs) */
    new MutationObserver(mutations => {
      const relevant = mutations.some(m =>
        [...m.addedNodes].some(n =>
          n.nodeType === 1 && (
            n.classList?.contains('ii')  ||    // Gmail email body wrapper
            n.classList?.contains('zA')  ||    // Gmail inbox row
            n.querySelectorAll?.('.a3s, [role="document"]').length > 0
          )
        )
      );
      if (relevant || mutations.length > 5) scanPage();
    }).observe(document.body, { childList: true, subtree: true });

    /* URL change detection (SPA navigation) */
    let lastHref = location.href;
    new MutationObserver(() => {
      if (location.href !== lastHref) {
        lastHref = location.href;
        console.log('[BrowserGuard Email] URL changed — re-scanning');
        setTimeout(scanPage, 800);
      }
    }).observe(document.documentElement, { childList: true, subtree: true });
  }

  /* Start */
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }

})();
