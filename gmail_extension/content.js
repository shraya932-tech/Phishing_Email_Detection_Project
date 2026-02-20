(function () {
  const API_URL = "http://127.0.0.1:5000/api/predict";
  const BANNER_ID = "phishguard-gmail-banner";
  let lastEmailSignature = "";
  let debounceTimer = null;

  function getVisibleText(el) {
    return (el && (el.innerText || el.textContent) ? (el.innerText || el.textContent).trim() : "");
  }

  function extractEmailData() {
    const main = document.querySelector("div[role='main']");
    if (!main) return null;

    const subjectEl = main.querySelector("h2.hP");
    const bodyCandidates = Array.from(main.querySelectorAll("div.a3s"));
    const visibleBody = bodyCandidates.find((node) => node.offsetParent !== null);

    const subject = getVisibleText(subjectEl);
    const body = getVisibleText(visibleBody);

    if (!subject && !body) return null;
    return { subject, body };
  }

  function removeBanner() {
    const existing = document.getElementById(BANNER_ID);
    if (existing) existing.remove();
  }

  function createBanner(message, confidenceText, riskLevel, variant) {
    removeBanner();

    const target = document.querySelector("div[role='main']") || document.body;
    const banner = document.createElement("div");
    banner.id = BANNER_ID;
    banner.className = `phishguard-banner phishguard-${variant}`;

    const title = document.createElement("div");
    title.className = "phishguard-title";
    title.textContent = message;

    const meta = document.createElement("div");
    meta.className = "phishguard-meta";
    meta.textContent = `Confidence: ${confidenceText} | Risk: ${riskLevel || "Unknown"}`;

    banner.appendChild(title);
    banner.appendChild(meta);
    target.prepend(banner);
  }

  async function analyzeCurrentEmail() {
    const emailData = extractEmailData();
    if (!emailData || !emailData.body) return;

    const signature = `${emailData.subject}::${emailData.body.slice(0, 600)}`;
    if (signature === lastEmailSignature) return;
    lastEmailSignature = signature;

    const requestBody = { email: `${emailData.subject}\n${emailData.body}`.slice(0, 200000) };

    try {
      const response = await fetch(API_URL, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(requestBody)
      });
      const result = await response.json();

      if (!response.ok || !result || !result.prediction) {
        createBanner("Analysis unavailable from local detector.", "-", "-", "warning");
        return;
      }

      const confidence = Math.round((Number(result.confidence) || 0) * 100);
      if (result.prediction === "PHISHING") {
        createBanner("⚠️ Warning: This email may be phishing.", `${confidence}%`, result.risk_level, "danger");
      } else {
        createBanner("✅ This email appears safe.", `${confidence}%`, result.risk_level, "safe");
      }
    } catch (_err) {
      createBanner("Local API not reachable at 127.0.0.1:5000.", "-", "-", "warning");
    }
  }

  function scheduleAnalysis() {
    if (debounceTimer) clearTimeout(debounceTimer);
    debounceTimer = setTimeout(analyzeCurrentEmail, 700);
  }

  const observer = new MutationObserver(() => {
    scheduleAnalysis();
  });
  observer.observe(document.body, { childList: true, subtree: true });

  scheduleAnalysis();
})();
