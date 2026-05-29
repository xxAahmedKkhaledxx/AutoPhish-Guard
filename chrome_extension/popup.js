const siteUrlEl = document.getElementById("site-url");
const resultBox = document.getElementById("result-box");
const probabilityEl = document.getElementById("probability");
const anomalyEl = document.getElementById("anomaly");
const reasonEl = document.getElementById("reason");

function setNeutral(message) {
  resultBox.className = "neutral";
  resultBox.textContent = message;
}

function setSafe(message) {
  resultBox.className = "safe";
  resultBox.textContent = message;
}

function setPhishing(message) {
  resultBox.className = "phishing";
  resultBox.textContent = message;
}

async function analyzeCurrentTab() {
  setNeutral("Reading current tab...");

  try {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });

    if (!tabs || tabs.length === 0) {
      setNeutral("No active tab found.");
      return;
    }

    const currentUrl = tabs[0].url || "";
    siteUrlEl.textContent = currentUrl;

    if (!currentUrl.startsWith("http://") && !currentUrl.startsWith("https://")) {
      setNeutral("This page is not a standard web URL.");
      return;
    }

    setNeutral("Analyzing...");

    const response = await fetch("http://127.0.0.1:8000/predict", {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ url: currentUrl })
    });

    if (!response.ok) {
      const text = await response.text();
      setNeutral("API error: " + text);
      return;
    }

    const data = await response.json();
    console.log("RAW API RESPONSE:", data);

    if (!data) {
      setNeutral("No response from server");
      return;
    }

    probabilityEl.textContent = Number(data.prob_phishing).toFixed(6);
    anomalyEl.textContent = Number(data.anomaly_score).toFixed(6);
    reasonEl.textContent = data.reason;

    console.log("API DATA:", data);
    if (Number(data.is_phishing) === 1) {
      setPhishing("⚠️ Phishing detected");
    } else {
      setSafe("✅ Website appears safe");
    }

  } catch (error) {
    setNeutral("Connection error: " + error.message);
  }
}

analyzeCurrentTab();