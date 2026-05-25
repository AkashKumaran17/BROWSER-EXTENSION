document.addEventListener("DOMContentLoaded", () => {
  const urlParams = new URLSearchParams(window.location.search);
  const targetUrl = urlParams.get("url");
  const score     = parseInt(urlParams.get("score") || "8", 10);
  const reasons   = (urlParams.get("reasons") || "").split("|").filter(Boolean);

  /* ── Show the blocked URL ── */
  if (targetUrl) {
    document.getElementById("blocked-url").innerText = targetUrl;
  }

  /* ── Populate threat reasons ── */
  const list = document.getElementById("threat-list");
  if (reasons.length > 0) {
    list.innerHTML = reasons.map(r =>
      `<li><i class="fas fa-times-circle" style="color:var(--accent-danger)"></i>${r}</li>`
    ).join("");
  }

  /* ── Threat score bar ── */
  const capScore = Math.min(score, 14);
  const pct = Math.round((capScore / 14) * 100);
  document.getElementById("score-value").innerText = `${score}/14`;
  const fill = document.getElementById("score-bar-fill");
  setTimeout(() => { fill.style.width = pct + "%"; }, 400);

  /* ── Return to Safety button ── */
  document.getElementById("backBtn").addEventListener("click", () => {
    history.back();
    setTimeout(() => window.close(), 200);
  });

  /* ── Close Tab button — no "proceed anyway" on malicious sites ── */
  document.getElementById("closeBtn").addEventListener("click", () => {
    window.close();
    // Fallback: navigate back if close is blocked
    setTimeout(() => history.back(), 150);
  });
});