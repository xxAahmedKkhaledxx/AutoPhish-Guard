chrome.storage.local.get(
  ["phishing_url", "phishing_prob", "phishing_reason", "safe_url"],
  (result) => {

    const blockedUrl = result.phishing_url  || "Unknown URL";
    const safeUrl    = result.safe_url      || "https://www.google.com";
    const prob       = parseFloat(result.phishing_prob) || 0;
    const reason     = result.phishing_reason || "both";

    // Fill URL
    document.getElementById("urlDisplay").textContent = blockedUrl;

    // Fill probability
    const pct = (prob * 100).toFixed(1);
    document.getElementById("probDisplay").textContent = pct + "%";
    document.getElementById("probBar").style.width = pct + "%";

    // Fill reason
    const reasonMap = {
      "both":       "Both models flagged this URL",
      "supervised": "Supervised classifier flagged this URL",
      "anomaly":    "Anomaly detector flagged this URL",
      "none":       "Flagged by threshold"
    };
    document.getElementById("reasonBadge").textContent =
      "Reason: " + (reasonMap[reason] || reason);

    // ── Go back button ────────────────────────────────────────────────────
    document.getElementById("btnBack").addEventListener("click", () => {
      chrome.storage.local.remove(
        ["phishing_url", "phishing_prob", "phishing_reason", "safe_url"]
      );
      window.location.href = safeUrl;
    });

    // ── Proceed anyway button ─────────────────────────────────────────────
    document.getElementById("btnContinue").addEventListener("click", () => {
      const confirmed = confirm(
        "WARNING: This site was flagged as phishing with " +
        pct + "% confidence.\n\nAre you sure you want to continue?"
      );
      if (confirmed) {
        // Save this URL as allowed once — background.js will skip it next time
        chrome.storage.local.set({ allowed_once: blockedUrl }, () => {
          window.location.href = blockedUrl;
        });
      }
    });

  }
);