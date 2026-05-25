document.addEventListener("DOMContentLoaded", () => {
  const urlParams = new URLSearchParams(window.location.search);
  const targetUrl = urlParams.get("url");
  const reasons   = (urlParams.get("reasons") || "").split("|").filter(Boolean);

  if (targetUrl) {
    document.getElementById("warning-url").innerText = targetUrl;
  }

  /* ── Populate reasons list ── */
  if (reasons.length > 0) {
    const list = document.getElementById("warning-reasons");
    list.innerHTML = reasons.map(r =>
      `<li><i class="fas fa-exclamation" style="color:var(--accent-warning)"></i>${r}</li>`
    ).join("");
  }

  document.getElementById("backBtn").addEventListener("click", () => {
    history.back();
    setTimeout(() => window.close(), 100);
  });

  document.getElementById("proceedBtn").addEventListener("click", () => {
    if (!targetUrl) return;

    // ── KEY FIX: Tell background to whitelist this URL for this session ──
    // so it won't loop back to warning.html when the user navigates there.
    chrome.runtime.sendMessage({ action: "bypassURL", url: targetUrl }, () => {
      window.location.href = targetUrl;
    });
  });
});
