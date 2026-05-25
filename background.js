/* ============================================================
   BrowserGuard — Background Service Worker v2.0
   Monitors every navigation, classifies threats, responds fast.
   ============================================================ */

const VT_API_KEY = "a96cd742316912bad874d969a93e6665e6bc77f065a0b84d2492cbca3c534428";
const CACHE_TTL_MS = 10 * 60 * 1000; // 10 minutes
const BYPASS_TTL_MS = 5 * 60 * 1000; // 5 minutes — user-approved bypass expires

/* ─── In-memory fast cache (cleared on SW restart, backed by storage) ─── */
let memCache = {};

/* ─── Session bypass set ─── 
   When user clicks "Continue Anyway" on a suspicious warning page,
   the URL is added here so background.js won't re-intercept it.
   Each entry stores a timestamp and expires after BYPASS_TTL_MS.
*/
let bypassedURLs = {}; // { [url]: timestamp }

/* ── Is this URL currently user-bypassed? ── */
function isBypassed(url) {
  const entry = bypassedURLs[url];
  if (!entry) return false;
  if (Date.now() - entry > BYPASS_TTL_MS) {
    delete bypassedURLs[url]; // expired
    return false;
  }
  return true;
}

/* ── Listen for bypass requests from warning.js / content.js ── */
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action === "bypassURL" && message.url) {
    bypassedURLs[message.url] = Date.now();
    console.log("[BrowserGuard] User bypassed:", message.url);
    sendResponse({ ok: true });
  }

  // Manual scan from popup: { action: "scanURL", url }
  if (message.action === "scanURL" && message.url) {
    analyzeURL(message.url).then(result => {
      sendResponse(result);
    });
    return true; // keep channel open for async
  }

  return true;
});

/* ============================================================
   LISTENER 1 — onBeforeNavigate (FAST PATH)
   Fires BEFORE the browser makes any network request.
   Used to intercept cached known-bad URLs instantly.
   ============================================================ */
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const url = details.url;
  if (!url || isInternalURL(url)) return;
  if (isBypassed(url)) return; // user already chose to continue

  // Only act if we have a cached result — no delay for new URLs
  const cached = await getCached(url);
  if (!cached) return;

  const { result, score, reasons } = cached;

  if (result === "malicious") {
    console.log("[BrowserGuard] PRE-BLOCK (cached):", url);
    // Try inline danger overlay first; fall back to block page
    const sent = await safeTabMessage(details.tabId, { action: "showDanger", url, reasons });
    if (!sent) await safeTabUpdate(details.tabId, blockURL(url, score, reasons));

  } else if (result === "suspicious") {
    console.log("[BrowserGuard] PRE-WARN (cached):", url);
    // Try inline warning overlay first; fall back to warning page
    const sent = await safeTabMessage(details.tabId, { action: "showWarning", url, reasons });
    if (!sent) await safeTabUpdate(details.tabId, warnURL(url, reasons));
  }
  // Safe → do nothing
});

/* ============================================================
   LISTENER 3 — onErrorOccurred
   Fires when a page fails to load (timeout, DNS error, etc).
   Intercepts these dead pages and shows block/warning instead.
   ============================================================ */
chrome.webNavigation.onErrorOccurred.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const url = details.url;
  if (!url || isInternalURL(url)) return;
  if (url.includes(chrome.runtime.id)) return;
  if (isBypassed(url)) return; // user already chose to continue

  // Run analysis on the failed URL
  const { result, score, reasons } = await analyzeURL(url);
  logActivity(url, result, score, reasons);

  if (result === "malicious") {
    console.log("[BrowserGuard] BLOCK after error:", url);
    const sent = await safeTabMessage(details.tabId, { action: "showDanger", url, reasons });
    if (!sent) await safeTabUpdate(details.tabId, blockURL(url, score, reasons));

  } else if (result === "suspicious") {
    console.log("[BrowserGuard] WARN after error:", url);
    const sent = await safeTabMessage(details.tabId, { action: "showWarning", url, reasons });
    if (!sent) await safeTabUpdate(details.tabId, warnURL(url, reasons));
  }
  // Safe → do nothing
});

/* ============================================================
   LISTENER 2 — onCommitted (ANALYSIS PATH)
   Fires when Chrome has committed to a navigation.
   Used for full analysis of new (uncached) URLs.
   ============================================================ */
chrome.webNavigation.onCommitted.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const url = details.url;
  if (!url || isInternalURL(url)) return;

  // Skip if this is OUR own block/warning page
  if (url.includes(chrome.runtime.id)) return;

  // Skip if user explicitly chose to proceed past the warning
  if (isBypassed(url)) return;

  console.log("[BrowserGuard] Analyzing:", url);

  const { result, score, reasons } = await analyzeURL(url);

  console.log(`[BrowserGuard] Result: ${result} (score: ${score}) — ${reasons.join(", ")}`);

  logActivity(url, result, score, reasons);

  if (result === "malicious") {
    // Show red danger overlay inline; fall back to full block page
    const sent = await safeTabMessage(details.tabId, { action: "showDanger", url, reasons });
    if (!sent) await safeTabUpdate(details.tabId, blockURL(url, score, reasons));

  } else if (result === "suspicious") {
    // Show yellow warning overlay inline; fall back to warning page
    const sent = await safeTabMessage(details.tabId, { action: "showWarning", url, reasons });
    if (!sent) await safeTabUpdate(details.tabId, warnURL(url, reasons));
  }
  // Safe → do nothing at all, let the page load normally
});

/* ============================================================
   SAFE TAB HELPERS — never throw "No tab with id" errors
   ============================================================ */
function blockURL(url, score, reasons) {
  return chrome.runtime.getURL("block.html") +
    "?url=" + encodeURIComponent(url) +
    "&score=" + score +
    "&reasons=" + encodeURIComponent(reasons.join("|"));
}

function warnURL(url, reasons) {
  return chrome.runtime.getURL("warning.html") +
    "?url=" + encodeURIComponent(url) +
    "&reasons=" + encodeURIComponent(reasons.join("|"));
}

async function safeTabUpdate(tabId, url) {
  try {
    await chrome.tabs.update(tabId, { url });
    return true;
  } catch (e) {
    console.warn("[BrowserGuard] Tab update skipped:", e.message);
    return false;
  }
}

async function safeTabMessage(tabId, message) {
  try {
    await chrome.tabs.sendMessage(tabId, message);
    return true;
  } catch (e) {
    return false;
  }
}

/* ============================================================
   CORE ANALYSIS ENGINE
   ============================================================ */
/* ── Internal URL guard ── */
function isInternalURL(url) {
  // All non-web protocols that must NEVER be analyzed or fetched
  const internalPrefixes = [
    "chrome://",
    "chrome-extension://",
    "chrome-devtools://",
    "devtools://",
    "about:",
    "data:",
    "javascript:",
    "blob:",
    "file://",
    "ws://",
    "wss://",
    "ftp://",
    "mailto:"
  ];
  return internalPrefixes.some(prefix => url.startsWith(prefix));
}

/* ── Read from cache only (no analysis) ── */
async function getCached(url) {
  if (memCache[url]) {
    const c = memCache[url];
    if (Date.now() - c.timestamp < CACHE_TTL_MS) return c;
    delete memCache[url];
  }
  const storageKey = "cache_" + btoa(url).slice(0, 60);
  const stored = await new Promise(resolve =>
    chrome.storage.local.get([storageKey], d => resolve(d[storageKey]))
  );
  if (stored && Date.now() - stored.timestamp < CACHE_TTL_MS) {
    memCache[url] = stored;
    return stored;
  }
  return null;
}

/* ============================================================
   KNOWN-SAFE WHITELIST
   IPs / domains that are definitively safe — skip all analysis.
   ============================================================ */
const SAFE_HOSTS = new Set([
  // DNS servers
  "8.8.8.8", "8.8.4.4",       // Google DNS
  "1.1.1.1", "1.0.0.1",       // Cloudflare DNS
  "9.9.9.9",                   // Quad9
  "208.67.222.222",            // OpenDNS
  // Trusted domains
  "google.com", "www.google.com",
  "youtube.com", "www.youtube.com",
  "github.com", "www.github.com",
  "wikipedia.org", "www.wikipedia.org",
  "cloudflare.com", "www.cloudflare.com",
  "microsoft.com", "www.microsoft.com",
  "apple.com", "www.apple.com",
  "mozilla.org", "www.mozilla.org"
]);

/* ─── Is this a private / loopback IP? ─── */
function isPrivateIP(hostname) {
  return (
    /^127\./.test(hostname) ||
    /^10\./.test(hostname) ||
    /^192\.168\./.test(hostname) ||
    /^172\.(1[6-9]|2[0-9]|3[01])\./.test(hostname) ||
    hostname === "localhost" ||
    hostname === "::1"
  );
}

async function analyzeURL(url) {
  // 1. Check cache first
  const cached = await getCached(url);
  if (cached) return cached;

  let hostname = "";
  try { hostname = new URL(url).hostname; } catch {}

  // 2a. Private/loopback IPs — always safe, never analyze
  if (isPrivateIP(hostname)) {
    return { result: "safe", score: 0, reasons: ["Private/local network address"], timestamp: Date.now() };
  }

  // 2b. Known-safe whitelist — skip expensive analysis instantly
  if (SAFE_HOSTS.has(hostname)) {
    const entry = { result: "safe", score: 0, reasons: ["Trusted domain/IP"], timestamp: Date.now() };
    memCache[url] = entry;
    return entry;
  }

  let score = 0;
  let reasons = [];

  // 3. Heuristics — instant, local, no network
  const { hScore, hReasons } = checkHeuristics(url);
  score += hScore;
  reasons.push(...hReasons);

  // 4. Expand shortened URLs (only if a shortener is detected)
  const expanded = await expandURL(url);
  if (expanded !== url) {
    const { hScore: eScore, hReasons: eReasons } = checkHeuristics(expanded);
    if (eScore > 0) {
      score += eScore;
      reasons.push("Shortened URL expands to suspicious target");
    }
  }

  // 5. VirusTotal — always called (cache prevents redundant API hits)
  const vtResult = await checkVirusTotal(url);
  if (vtResult === "malicious") { score += 6; reasons.push("VirusTotal: flagged malicious"); }
  if (vtResult === "suspicious") { score += 3; reasons.push("VirusTotal: flagged suspicious"); }

  // 6. Classify
  let result = "safe";
  if (score >= 5 && score < 8) result = "suspicious";
  if (score >= 8) result = "malicious";

  const entry = { result, score, reasons, timestamp: Date.now() };

  // Cache in memory and storage
  memCache[url] = entry;
  const storageKey = "cache_" + btoa(encodeURIComponent(url)).slice(0, 60);
  const cacheObj = {};
  cacheObj[storageKey] = entry;
  chrome.storage.local.set(cacheObj);

  return entry;
}

/* ============================================================
   HEURISTICS — runs synchronously, zero network cost
   ============================================================ */
function checkHeuristics(url) {
  let hScore = 0;
  let hReasons = [];

  let hostname = "", pathname = "";
  try {
    const parsed = new URL(url);
    hostname = parsed.hostname;
    pathname = parsed.pathname;
  } catch { return { hScore: 0, hReasons: [] }; }

  const urlLower = url.toLowerCase();

  // ── Known safe-browsing test / threat-demo domains (instant flag) ──
  const knownThreatDomains = [
    "testsafebrowsing.appspot.com",
    "malware.wicar.org",
    "testphp.vulnweb.com",
    "eicar.org"
  ];
  if (knownThreatDomains.some(d => hostname.includes(d))) {
    hScore += 6;
    hReasons.push("Known threat-testing / malware demonstration domain");
  }

  // ── Malware / phishing threat keywords in the full URL (HIGH weight) ──
  const threatKeywords = [
    "phishing", "malware", "ransomware", "exploit", "trojan",
    "virus", "spyware", "keylogger", "backdoor", "rootkit",
    "dropper", "payload", "eicar", "c2", "command-and-control"
  ];
  const matchedThreat = threatKeywords.filter(k => urlLower.includes(k));
  if (matchedThreat.length > 0) {
    hScore += Math.min(matchedThreat.length * 3, 9); // high weight: 3 pts each, max 9
    hReasons.push(`Threat keywords in URL: ${matchedThreat.slice(0, 3).join(", ")}`);
  }

  // Raw IP address instead of domain — suspicious but lower score (VT will confirm)
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) {
    hScore += 3; // reduced from 5 to avoid false positives; VT will raise if truly bad
    hReasons.push("Raw IP address used instead of domain");
  }

  // Suspicious phishing / social-engineering keywords in path/query
  const suspiciousKeywords = [
    "login", "verify", "signin", "secure", "account",
    "update", "confirm", "password", "bank", "paypal",
    "unlock", "suspend", "billing", "invoice", "urgent",
    "alert", "blocked", "authenticate", "validate"
  ];
  const matchedKW = suspiciousKeywords.filter(k => urlLower.includes(k));
  if (matchedKW.length > 0) {
    hScore += Math.min(matchedKW.length * 1, 3);
    hReasons.push(`Suspicious keywords: ${matchedKW.slice(0, 3).join(", ")}`);
  }

  // Too many subdomains (typosquatting / phishing)
  const dots = (hostname.match(/\./g) || []).length;
  if (dots > 3) {
    hScore += 2;
    hReasons.push("Excessive subdomains detected");
  }

  // Very long URL (obfuscation)
  if (url.length > 100) {
    hScore += 1;
    hReasons.push("Unusually long URL");
  }

  // Free/suspicious hosting domains
  const suspiciousTLDs = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top",
    ".click", ".loan", ".work", ".date", ".racing", ".download", ".stream"];
  if (suspiciousTLDs.some(tld => hostname.endsWith(tld))) {
    hScore += 2;
    hReasons.push("High-risk TLD detected");
  }

  // Punycode / internationalized domains (IDN homograph attacks)
  if (hostname.includes("xn--")) {
    hScore += 3;
    hReasons.push("Internationalized domain (possible IDN homograph attack)");
  }

  // @ symbol in URL (user@host trick)
  if (url.includes("@")) {
    hScore += 3;
    hReasons.push("URL contains '@' — possible credential trick");
  }

  // Hex or percent-encoded characters in hostname
  if (/%[0-9a-f]{2}/i.test(hostname)) {
    hScore += 2;
    hReasons.push("Encoded characters in hostname");
  }

  // Data URI abuse check
  if (url.startsWith("data:text/html")) {
    hScore += 5;
    hReasons.push("Data URI HTML page — common phishing vector");
  }

  return { hScore, hReasons };
}

/* ============================================================
   VIRUSTOTAL API — Fast-path: GET existing report first,
   only POST for new scan if no cached data exists in VT.
   ============================================================ */
async function checkVirusTotal(url) {
  try {
    // Build the URL identifier VT uses (base64url of the URL, no padding)
    const urlId = btoa(url).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

    // ── FAST PATH: GET existing report (instant, no wait) ──
    const getRes = await fetch(`https://www.virustotal.com/api/v3/urls/${urlId}`, {
      headers: { "x-apikey": VT_API_KEY }
    });

    if (getRes.ok) {
      const getData = await getRes.json();
      const stats = getData?.data?.attributes?.last_analysis_stats;
      if (stats) {
        console.log("[BrowserGuard] VT fast path hit for:", url);
        if (stats.malicious >= 2) return "malicious";
        if (stats.malicious === 1 || stats.suspicious >= 2) return "suspicious";
        return "safe";
      }
    }

    // ── SLOW PATH: Submit URL for new scan, then poll ──
    const submitRes = await fetch("https://www.virustotal.com/api/v3/urls", {
      method: "POST",
      headers: {
        "x-apikey": VT_API_KEY,
        "Content-Type": "application/x-www-form-urlencoded"
      },
      body: `url=${encodeURIComponent(url)}`
    });

    if (!submitRes.ok) return "safe";
    const submitData = await submitRes.json();
    const analysisId = submitData?.data?.id;
    if (!analysisId) return "safe";

    // Poll up to 3 times with 1.5s intervals (max 4.5s total, down from fixed 2s)
    for (let attempt = 0; attempt < 3; attempt++) {
      await new Promise(r => setTimeout(r, 1500));
      const reportRes = await fetch(`https://www.virustotal.com/api/v3/analyses/${analysisId}`, {
        headers: { "x-apikey": VT_API_KEY }
      });
      if (!reportRes.ok) continue;
      const reportData = await reportRes.json();
      const status = reportData?.data?.attributes?.status;
      const stats  = reportData?.data?.attributes?.stats;

      if (status === "completed" && stats) {
        if (stats.malicious >= 2) return "malicious";
        if (stats.malicious === 1 || stats.suspicious >= 2) return "suspicious";
        return "safe";
      }
    }

    return "safe"; // analysis pending, don't block
  } catch (e) {
    console.warn("[BrowserGuard] VT error:", e);
    return "safe";
  }
}

/* ============================================================*/
/*URL EXPANDER (for shorteners like bit.ly, t.co)*/
/* ============================================================ */
async function expandURL(url) {
  // Only attempt to expand plain http/https URLs — never internal/devtools/file URLs
  if (!url.startsWith("http://") && !url.startsWith("https://")) return url;

  const shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "shorturl.at",
    "ow.ly", "buff.ly", "rebrand.ly", "is.gd", "v.gd"];

  const isShort = shorteners.some(d => url.includes(d));
  if (!isShort) return url;

  try {
    const response = await fetch(url, { method: "GET", redirect: "follow" });
    const expanded = response.url || url;

    // Safety: never return an internal URL even if the shortener redirects there
    if (!expanded.startsWith("http://") && !expanded.startsWith("https://")) return url;

    return expanded;
  } catch {
    return url;
  }
}

/* ============================================================
   ACTIVITY LOGGING
   ============================================================ */
function logActivity(url, result, score, reasons) {
  chrome.storage.local.get(["logs"], (data) => {
    let logs = data.logs || [];
    logs.unshift({
      url,
      result,
      score,
      reasons,
      time: new Date().toLocaleString()
    });
    // Keep only the last 100 entries
    if (logs.length > 100) logs = logs.slice(0, 100);
    chrome.storage.local.set({ logs });
  });
}