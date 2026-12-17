// VEYON OPS - Browser Enforcer Background Service Worker (Manifest V3)
const AGENT_BASE = "http://127.0.0.1:11105/api/browser";
let currentPolicy = { mode: "monitor", target_url: "", allowed_domains: [] };

async function fetchPolicyFromAgent() {
  try {
    const res = await fetch(`${AGENT_BASE}/status`);
    if (res.ok) {
      const data = await res.json();
      currentPolicy = {
        mode: data.mode || "monitor",
        target_url: data.target_url || "",
        allowed_domains: data.allowed_domains || []
      };
    }
  } catch (err) {
    // Agent offline or starting up
  }
}

async function sendHeartbeat(tab) {
  if (!tab || !tab.url || tab.url.startsWith("chrome://") || tab.url.startsWith("edge://")) return;
  try {
    await fetch(`${AGENT_BASE}/extension-heartbeat`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: tab.url,
        title: tab.title || "",
        browser: navigator.userAgent.includes("Edg/") ? "Microsoft Edge" : "Google Chrome",
        tab_id: tab.id
      })
    });
  } catch (err) {
    // Local loopback retry
  }
}

// Monitor navigation events
chrome.tabs.onActivated.addListener(async (activeInfo) => {
  try {
    const tab = await chrome.tabs.get(activeInfo.tabId);
    await sendHeartbeat(tab);
  } catch (e) {}
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab.url) {
    await sendHeartbeat(tab);

    // Strict Lock In-Browser Enforcement
    if (currentPolicy.mode === "strict_lock" && currentPolicy.target_url) {
      try {
        const parsed = new URL(tab.url);
        const host = parsed.hostname.toLowerCase();
        const allowed = currentPolicy.allowed_domains.map(d => d.toLowerCase());
        const targetHost = new URL(currentPolicy.target_url).hostname.toLowerCase();

        const isAllowed = host === targetHost || allowed.some(d => host === d || host.endsWith("." + d));
        if (!isAllowed && !tab.url.startsWith("http://127.0.0.1")) {
          // Redirect prohibited navigation back to authorized target URL
          chrome.tabs.update(tabId, { url: currentPolicy.target_url });
        }
      } catch (err) {}
    }
  }
});

// Periodic policy sync every 3 seconds
setInterval(fetchPolicyFromAgent, 3000);
fetchPolicyFromAgent();
