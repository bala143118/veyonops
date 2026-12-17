/**
 * VEYON OPS - Website Control Frontend Controller.
 * Provides real-time dynamic machine telemetry polling, policy application,
 * and lock state management without page reloads.
 */

let currentWebsiteMode = 'monitor';
let activeWebsiteMachineId = null;
let websitePollTimer = null;

function setWebsiteMode(mode) {
    currentWebsiteMode = mode;
    const btnMon = document.getElementById('btn-mode-monitor');
    const btnStrict = document.getElementById('btn-mode-strict');
    const modeText = document.getElementById('mode-text');

    if (mode === 'strict_lock') {
        btnStrict.className = "flex-1 py-2 px-3 rounded text-center font-bold bg-[#161b22] border border-amber-500 text-amber-400 transition";
        btnMon.className = "flex-1 py-2 px-3 rounded text-center font-bold bg-[#161b22] border border-[#21262d] text-gray-400 hover:text-emerald-300 transition";
        if (modeText) {
            modeText.innerText = "STRICT LOCK";
            modeText.className = "text-amber-400";
        }
    } else {
        btnMon.className = "flex-1 py-2 px-3 rounded text-center font-bold bg-[#161b22] border border-[#00ff66] text-[#00ff66] transition";
        btnStrict.className = "flex-1 py-2 px-3 rounded text-center font-bold bg-[#161b22] border border-[#21262d] text-gray-400 hover:text-amber-300 transition";
        if (modeText) {
            modeText.innerText = "MONITOR ONLY";
            modeText.className = "text-emerald-400";
        }
    }
}

function onWebsiteMachineChange() {
    const sel = document.getElementById('machine-select');
    const mid = sel ? sel.value : null;
    activeWebsiteMachineId = mid ? parseInt(mid, 10) : null;
    refreshWebsiteStatus();
}

function selectMachineById(id) {
    const sel = document.getElementById('machine-select');
    if (sel) {
        sel.value = id.toString();
        onWebsiteMachineChange();
    }
}

async function refreshWebsiteStatus() {
    // 1. Refresh individual selected machine
    if (activeWebsiteMachineId) {
        try {
            const res = await apiRequest(`/api/website-control/status/${activeWebsiteMachineId}`, { method: 'GET' });
            if (res && res.policy) {
                renderMachineTelemetry(res.policy);
            }
        } catch (err) {
            console.warn("Failed refreshing machine telemetry:", err);
        }
    } else {
        resetTelemetryCard();
    }

    // 2. Refresh fleet overview table
    try {
        const fleetRes = await apiRequest('/api/website-control/fleet-status', { method: 'GET' });
        if (fleetRes && fleetRes.fleet) {
            renderFleetMatrix(fleetRes.fleet);
        }
    } catch (err) {
        console.warn("Failed refreshing fleet overview:", err);
    }
}

function renderMachineTelemetry(policy) {
    const agentBadge = document.getElementById('agent-reachable-badge');
    const diagBox = document.getElementById('offline-diagnostic-box');
    const bName = document.getElementById('telemetry-browser');
    const bTitle = document.getElementById('telemetry-title');
    const bUrl = document.getElementById('telemetry-url');
    const enBadge = document.getElementById('telemetry-enforced-badge');
    const statusText = document.getElementById('status-text');

    if (!policy.agent_reachable) {
        if (agentBadge) {
            agentBadge.className = "px-2 py-0.5 rounded text-[10px] bg-rose-950 text-rose-400 border border-rose-800";
            agentBadge.innerText = "AGENT: OFFLINE";
        }
        if (diagBox) diagBox.classList.remove('hidden');
        if (statusText) {
            statusText.innerText = "OFFLINE";
            statusText.className = "text-rose-400";
        }
    } else {
        if (agentBadge) {
            agentBadge.className = "px-2 py-0.5 rounded text-[10px] bg-emerald-950 text-emerald-400 border border-emerald-800";
            agentBadge.innerText = "AGENT: ONLINE (11105)";
        }
        if (diagBox) diagBox.classList.add('hidden');
        if (statusText) {
            statusText.innerText = policy.state;
            statusText.className = policy.state === 'LOCKED' ? "text-amber-400 font-bold" : "text-emerald-400 font-bold";
        }
    }

    if (bName) bName.innerText = policy.browser_name || "-";
    if (bTitle) bTitle.innerText = policy.current_title || "-";
    if (bUrl) {
        if (policy.current_url) {
            bUrl.innerText = policy.current_url;
            bUrl.href = policy.current_url;
        } else {
            bUrl.innerText = "-";
            bUrl.href = "#";
        }
    }

    if (enBadge) {
        if (policy.state === 'LOCKED') {
            enBadge.className = "inline-block px-2 py-0.5 rounded text-[11px] font-semibold bg-amber-950 text-amber-300 border border-amber-800";
            enBadge.innerText = "LOCKED (REGISTRY + EXTENSION)";
        } else if (policy.state === 'MONITORING') {
            enBadge.className = "inline-block px-2 py-0.5 rounded text-[11px] font-semibold bg-emerald-950 text-emerald-300 border border-emerald-800";
            enBadge.innerText = "MONITORING ACTIVE";
        } else if (policy.state === 'POLICY_PENDING') {
            enBadge.className = "inline-block px-2 py-0.5 rounded text-[11px] font-semibold bg-blue-950 text-blue-300 border border-blue-800";
            enBadge.innerText = "PENDING ACKNOWLEDGEMENT";
        } else {
            enBadge.className = "inline-block px-2 py-0.5 rounded text-[11px] font-semibold bg-gray-800 text-gray-400";
            enBadge.innerText = policy.state;
        }
    }

    // Auto-fill target URL input if currently empty
    const urlInput = document.getElementById('target-url-input');
    if (urlInput && !urlInput.value && policy.target_url) {
        urlInput.value = policy.target_url;
    }
}

function resetTelemetryCard() {
    const agentBadge = document.getElementById('agent-reachable-badge');
    const diagBox = document.getElementById('offline-diagnostic-box');
    const bName = document.getElementById('telemetry-browser');
    const bTitle = document.getElementById('telemetry-title');
    const bUrl = document.getElementById('telemetry-url');
    const enBadge = document.getElementById('telemetry-enforced-badge');
    const statusText = document.getElementById('status-text');

    if (agentBadge) {
        agentBadge.className = "px-2 py-0.5 rounded text-[10px] bg-gray-800 text-gray-400";
        agentBadge.innerText = "AGENT: UNCHECKED";
    }
    if (diagBox) diagBox.classList.add('hidden');
    if (bName) bName.innerText = "-";
    if (bTitle) bTitle.innerText = "-";
    if (bUrl) { bUrl.innerText = "-"; bUrl.href = "#"; }
    if (enBadge) {
        enBadge.className = "inline-block px-2 py-0.5 rounded text-[11px] font-semibold bg-gray-800 text-gray-400";
        enBadge.innerText = "NONE";
    }
    if (statusText) {
        statusText.innerText = "SELECT COMPUTER";
        statusText.className = "text-gray-400";
    }
}

function renderFleetMatrix(fleetList) {
    fleetList.forEach(m => {
        const stateCell = document.getElementById(`fleet-state-${m.machine_id}`);
        const modeCell = document.getElementById(`fleet-mode-${m.machine_id}`);

        if (stateCell) {
            if (m.state === 'LOCKED') {
                stateCell.innerHTML = '<span class="text-amber-400 font-bold">&#128274; LOCKED</span>';
            } else if (m.state === 'MONITORING') {
                stateCell.innerHTML = '<span class="text-emerald-400 font-bold">&#9679; ONLINE</span>';
            } else if (m.state === 'POLICY_PENDING') {
                stateCell.innerHTML = '<span class="text-blue-400">PENDING</span>';
            } else {
                stateCell.innerHTML = '<span class="text-rose-400 font-normal">OFFLINE</span>';
            }
        }

        if (modeCell) {
            modeCell.innerText = m.mode ? m.mode.toUpperCase() : '-';
        }
    });
}

async function openWebsiteAction() {
    if (!activeWebsiteMachineId) {
        showToast("Please select a student computer first.", "error");
        return;
    }
    const urlInput = document.getElementById('target-url-input');
    const url = urlInput ? urlInput.value.trim() : "";
    if (!url) {
        showToast("Please enter a valid HTTP or HTTPS website URL.", "error");
        return;
    }

    const btn = document.getElementById('btn-open-url');
    if (btn) { btn.disabled = true; btn.innerText = "Opening..."; }

    try {
        const res = await apiRequest(`/api/website-control/open/${activeWebsiteMachineId}`, {
            method: 'POST',
            body: JSON.stringify({ url: url })
        });
        showToast(`Navigated student browser to ${url}`);
        refreshWebsiteStatus();
    } catch (err) {
        showToast(err.message, "error");
    } finally {
        if (btn) { btn.disabled = false; btn.innerHTML = "<span>&#9654; Open Website</span>"; }
    }
}

async function applyPolicyAction() {
    if (!activeWebsiteMachineId) {
        showToast("Please select a student computer first.", "error");
        return;
    }
    const urlInput = document.getElementById('target-url-input');
    const url = urlInput ? urlInput.value.trim() : "";
    if (!url) {
        showToast("Please enter an authorized target URL for the policy.", "error");
        return;
    }

    const btn = document.getElementById('btn-apply-policy');
    if (btn) { btn.disabled = true; btn.innerText = "Applying..."; }

    try {
        const res = await apiRequest(`/api/website-control/policy/${activeWebsiteMachineId}`, {
            method: 'POST',
            body: JSON.stringify({
                mode: currentWebsiteMode,
                target_url: url,
                allowed_domains: []
            })
        });
        showToast(`Policy applied: ${res.state} (${currentWebsiteMode.toUpperCase()})`);
        refreshWebsiteStatus();
    } catch (err) {
        showToast(err.message, "error");
    } finally {
        if (btn) { btn.disabled = false; btn.innerHTML = "<span>&#128737; Apply Policy</span>"; }
    }
}

async function unlockMachineAction() {
    if (!activeWebsiteMachineId) {
        showToast("Please select a student computer first.", "error");
        return;
    }

    const btn = document.getElementById('btn-unlock');
    if (btn) { btn.disabled = true; btn.innerText = "Unlocking..."; }

    try {
        const res = await apiRequest(`/api/website-control/unlock/${activeWebsiteMachineId}`, {
            method: 'POST',
            body: JSON.stringify({})
        });
        showToast("Unlocked machine: standard browsing restored.");
        setWebsiteMode('monitor');
        refreshWebsiteStatus();
    } catch (err) {
        showToast(err.message, "error");
    } finally {
        if (btn) { btn.disabled = false; btn.innerHTML = "<span>&#128275; Unlock</span>"; }
    }
}

document.addEventListener('DOMContentLoaded', () => {
    refreshWebsiteStatus();
    websitePollTimer = setInterval(refreshWebsiteStatus, 5000);
});
