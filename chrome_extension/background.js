// ─── AutoPhish-Guard Background Service Worker ───────────────────────────────

let lastSafeUrl = "https://www.google.com";

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {

  if (details.frameId !== 0) return;

  const url = details.url;

  if (
    url.startsWith("chrome://") ||
    url.startsWith("chrome-extension://") ||
    url.startsWith("about:") ||
    url.startsWith("edge://") ||
    !url.startsWith("http")
  ) return;

  // Check if user already approved this URL once
  chrome.storage.local.get(["allowed_once"], async (stored) => {
    const allowedOnce = stored.allowed_once || "";

    if (allowedOnce === url) {
      // User chose to proceed — clear the allow and let them through
      chrome.storage.local.remove("allowed_once");
      lastSafeUrl = url;
      return;
    }

    try {
      const response = await fetch("http://127.0.0.1:8000/predict", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url })
      });

      const data = await response.json();
      console.log("AUTO CHECK:", data);

      if (Number(data.is_phishing) === 1) {

        chrome.storage.local.set({
          phishing_url:    url,
          phishing_prob:   data.prob_phishing,
          phishing_reason: data.reason || "both",
          safe_url:        lastSafeUrl
        });

        chrome.tabs.update(details.tabId, {
          url: chrome.runtime.getURL("warning.html")
        });

        chrome.notifications.create({
          type: "basic",
          iconUrl: "icons/icon128.png",
          title: "Phishing Blocked",
          message: "AutoPhish-Guard blocked a dangerous site before it loaded."
        });

      } else {
        lastSafeUrl = url;
      }

    } catch (err) {
      console.log("AUTO ERROR:", err);
      lastSafeUrl = url;
    }

  });

});