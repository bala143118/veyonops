/**
 * VEYON OPS - Browser-Based Remote Desktop Client.
 * Handles MJPEG stream display, token session lifecycle, and gated mouse/keyboard input forwarding.
 */

let state = {
    sessionId: null,
    token: null,
    machineId: null,
    mode: 'view', // 'view' or 'control'
    isConnected: false,
    lastMouseMoveTime: 0,
};

function initRemoteDesktop() {
    const select = document.getElementById('machine-select');
    if (select && select.value) {
        state.machineId = parseInt(select.value, 10);
    }
}

function onMachineSelectChange() {
    const select = document.getElementById('machine-select');
    state.machineId = select.value ? parseInt(select.value, 10) : null;
    if (state.isConnected) {
        stopSession();
    }
}

function setMode(newMode) {
    if (newMode === 'control') {
        const confirmControl = confirm(
            "Caution: Enabling 'View + Control' permits sending remote mouse and keyboard inputs to the student computer.\n\nProceed?"
        );
        if (!confirmControl) return;
    }

    state.mode = newMode;
    const btnView = document.getElementById('btn-mode-view');
    const btnControl = document.getElementById('btn-mode-control');
    const modeText = document.getElementById('mode-text');

    if (newMode === 'control') {
        btnControl?.classList.add('border-amber-400', 'text-amber-300');
        btnControl?.classList.remove('border-[#21262d]', 'text-gray-400');
        btnView?.classList.remove('border-[#00ff66]', 'text-[#00ff66]');
        btnView?.classList.add('border-[#21262d]', 'text-gray-400');
        if (modeText) {
            modeText.innerText = 'VIEW + CONTROL';
            modeText.className = 'text-amber-400 font-bold';
        }
    } else {
        btnView?.classList.add('border-[#00ff66]', 'text-[#00ff66]');
        btnView?.classList.remove('border-[#21262d]', 'text-gray-400');
        btnControl?.classList.remove('border-amber-400', 'text-amber-300');
        btnControl?.classList.add('border-[#21262d]', 'text-gray-400');
        if (modeText) {
            modeText.innerText = 'VIEW ONLY';
            modeText.className = 'text-emerald-400 font-bold';
        }
    }

    // If currently connected and mode changes, re-establish with new authorization
    if (state.isConnected) {
        startSession();
    }
}

async function startSession() {
    const select = document.getElementById('machine-select');
    if (!select || !select.value) {
        showError("Please select a student computer from the dropdown first.");
        return;
    }

    const machineId = parseInt(select.value, 10);
    state.machineId = machineId;

    hideError();
    setLoading(true);
    updateStatus('CONNECTING', 'text-cyan-400');

    try {
        const res = await apiRequest('/api/remote-desktop/session', {
            method: 'POST',
            body: JSON.stringify({
                machine_id: machineId,
                mode: state.mode
            })
        });

        if (!res.success) {
            throw new Error(res.error || 'Failed to establish session');
        }

        // If slave agent port is not reachable, display diagnostic card immediately
        if (res.agent_reachable === false) {
            setLoading(false);
            updateStatus('AGENT OFFLINE', 'text-amber-400');
            showDiagnosticCard(res);
            return;
        }

        state.sessionId = res.session_id;
        state.token = res.token;
        state.isConnected = true;

        const img = document.getElementById('remote-stream-img');
        const placeholder = document.getElementById('screen-placeholder');
        const diagCard = document.getElementById('diagnostic-card');
        const canvas = document.getElementById('input-overlay-canvas');
        const privacyPill = document.getElementById('privacy-pill');

        if (diagCard) diagCard.classList.add('hidden');
        img.src = res.stream_url;
        img.classList.remove('hidden');
        placeholder.classList.add('hidden');
        privacyPill?.classList.remove('hidden');

        let loaded = false;
        img.onload = () => {
            loaded = true;
            setLoading(false);
            updateStatus('STREAMING LIVE', 'text-emerald-400');
            attachInputHandlers();
        };

        img.onerror = () => {
            setLoading(false);
            updateStatus('CONNECTION FAILED', 'text-rose-400');
            state.isConnected = false;
            showDiagnosticCard(res);
        };

        // 6-second watchdog in case stream hangs without firing onerror
        setTimeout(() => {
            if (!loaded && state.isConnected) {
                setLoading(false);
                updateStatus('AGENT UNRESPONSIVE', 'text-amber-400');
                showDiagnosticCard(res);
            }
        }, 6000);

        document.getElementById('btn-start').disabled = true;
        document.getElementById('btn-stop').disabled = false;
        document.getElementById('btn-reconnect').disabled = false;

        showToast(`Remote desktop session active for ${res.machine.hostname}`);
    } catch (err) {
        setLoading(false);
        updateStatus('ERROR', 'text-rose-400');
        showError(err.message || 'Session negotiation failed');
    }
}

async function stopSession() {
    if (!state.sessionId) {
        resetViewport();
        return;
    }

    try {
        await apiRequest(`/api/remote-desktop/session/${state.sessionId}/revoke`, {
            method: 'POST'
        });
    } catch (err) {
        console.warn("Revoke notification error:", err);
    } finally {
        resetViewport();
        showToast("Remote desktop session stopped.");
    }
}

function reconnectSession() {
    if (!state.machineId) return;
    startSession();
}

function showDiagnosticCard(res) {
    const diagCard = document.getElementById('diagnostic-card');
    const placeholder = document.getElementById('screen-placeholder');
    const img = document.getElementById('remote-stream-img');
    const canvas = document.getElementById('input-overlay-canvas');
    const veyonBanner = document.getElementById('diag-veyon-banner');
    const title = document.getElementById('diag-title');
    const desc = document.getElementById('diag-desc');

    if (img) img.classList.add('hidden');
    if (canvas) canvas.classList.add('hidden');
    if (placeholder) placeholder.classList.add('hidden');

    if (diagCard) {
        diagCard.classList.remove('hidden');
        const host = res.machine?.hostname || 'Student PC';
        const ip = res.machine?.ip || 'target IP';
        if (title) title.innerText = `Slave Agent Offline on ${host}`;
        if (desc) desc.innerText = `Network communication with ${host} (${ip}) succeeded, but the VEYON OPS Slave Desktop Agent is not running on port ${res.slave_port || 11105}.`;

        if (veyonBanner) {
            if (res.veyon_service_reachable) {
                veyonBanner.classList.remove('hidden');
            } else {
                veyonBanner.classList.add('hidden');
            }
        }
    }
}

async function launchNativeVeyon(machineId) {
    const select = document.getElementById('machine-select');
    const id = machineId || state.machineId || (select ? parseInt(select.value, 10) : null);
    if (!id) {
        showError("Please select a student computer first.");
        return;
    }

    showToast("Launching native Veyon viewer window...");
    try {
        const res = await apiRequest(`/api/fleet/${id}/remote-view`, { method: 'POST' });
        if (res.success) {
            showToast(res.message || "Native Veyon window launched successfully.");
        } else {
            showError(res.error || "Failed to launch native Veyon window.");
        }
    } catch (err) {
        showError("Native Veyon error: " + err.message);
    }
}

function copyCommand(btn, text) {
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(() => {
            const orig = btn.innerHTML;
            btn.innerHTML = '<span>✓ Copied!</span>';
            btn.classList.add('text-emerald-400', 'border-emerald-500');
            setTimeout(() => {
                btn.innerHTML = orig;
                btn.classList.remove('text-emerald-400', 'border-emerald-500');
            }, 2000);
            showToast('Command copied to clipboard');
        }).catch(() => {
            prompt("Copy this command (Ctrl+C):", text);
        });
    } else {
        prompt("Copy this command (Ctrl+C):", text);
    }
}

function resetViewport() {
    state.isConnected = false;
    state.sessionId = null;
    state.token = null;

    const img = document.getElementById('remote-stream-img');
    const placeholder = document.getElementById('screen-placeholder');
    const diagCard = document.getElementById('diagnostic-card');
    const canvas = document.getElementById('input-overlay-canvas');
    const privacyPill = document.getElementById('privacy-pill');

    if (img) {
        img.src = '';
        img.classList.add('hidden');
    }
    if (diagCard) diagCard.classList.add('hidden');
    if (placeholder) placeholder.classList.remove('hidden');
    if (canvas) canvas.classList.add('hidden');
    if (privacyPill) privacyPill.classList.add('hidden');

    document.getElementById('btn-start').disabled = false;
    document.getElementById('btn-stop').disabled = true;
    document.getElementById('btn-reconnect').disabled = true;

    updateStatus('DISCONNECTED', 'text-gray-400');
}

function toggleFullscreen() {
    const vp = document.getElementById('desktop-viewport');
    if (!vp) return;

    if (!document.fullscreenElement) {
        vp.requestFullscreen().catch(err => {
            showToast(`Fullscreen error: ${err.message}`, 'error');
        });
    } else {
        document.exitFullscreen();
    }
}

function updateStatus(text, colorClass) {
    const el = document.getElementById('status-text');
    if (el) {
        el.innerText = text;
        el.className = colorClass;
    }
}

function setLoading(isLoading) {
    const el = document.getElementById('stream-loading');
    if (el) {
        el.classList.toggle('hidden', !isLoading);
    }
}

function showError(msg) {
    const banner = document.getElementById('session-error-banner');
    const txt = document.getElementById('session-error-msg');
    if (banner && txt) {
        txt.innerText = msg;
        banner.classList.remove('hidden');
    }
}

function hideError() {
    const banner = document.getElementById('session-error-banner');
    if (banner) banner.classList.add('hidden');
}

// --------------------------------------------------------------------------
// Input Forwarding Engine (Condition 6: Gated by mode == 'control')
// --------------------------------------------------------------------------
function attachInputHandlers() {
    const img = document.getElementById('remote-stream-img');
    const canvas = document.getElementById('input-overlay-canvas');
    if (!img || !canvas) return;

    // Position canvas overlay exactly over the image
    canvas.width = img.clientWidth || 1280;
    canvas.height = img.clientHeight || 720;
    canvas.classList.remove('hidden');
    canvas.focus();

    // Mouse move with 30fps throttle
    canvas.onmousemove = (e) => {
        if (state.mode !== 'control' || !state.isConnected) return;
        const now = Date.now();
        if (now - state.lastMouseMoveTime < 33) return; // ~30 fps cap
        state.lastMouseMoveTime = now;

        const rect = img.getBoundingClientRect();
        const x = (e.clientX - rect.left) / rect.width;
        const y = (e.clientY - rect.top) / rect.height;
        sendInputPayload({ type: 'move', x, y });
    };

    // Mouse clicks
    canvas.onmousedown = (e) => {
        if (state.mode !== 'control' || !state.isConnected) return;
        e.preventDefault();
        canvas.focus();
        const rect = img.getBoundingClientRect();
        const x = (e.clientX - rect.left) / rect.width;
        const y = (e.clientY - rect.top) / rect.height;
        const btn = e.button === 2 ? 'right' : e.button === 1 ? 'middle' : 'left';
        sendInputPayload({ type: 'down', x, y, button: btn });
    };

    canvas.onmouseup = (e) => {
        if (state.mode !== 'control' || !state.isConnected) return;
        e.preventDefault();
        const rect = img.getBoundingClientRect();
        const x = (e.clientX - rect.left) / rect.width;
        const y = (e.clientY - rect.top) / rect.height;
        const btn = e.button === 2 ? 'right' : e.button === 1 ? 'middle' : 'left';
        sendInputPayload({ type: 'up', x, y, button: btn });
    };

    // Prevent default browser right-click context menu on canvas
    canvas.oncontextmenu = (e) => {
        e.preventDefault();
    };

    // Mouse wheel
    canvas.onwheel = (e) => {
        if (state.mode !== 'control' || !state.isConnected) return;
        e.preventDefault();
        const rect = img.getBoundingClientRect();
        const x = (e.clientX - rect.left) / rect.width;
        const y = (e.clientY - rect.top) / rect.height;
        const delta = e.deltaY < 0 ? 120 : -120;
        sendInputPayload({ type: 'wheel', x, y, delta });
    };

    // Keyboard events
    canvas.onkeydown = (e) => {
        if (state.mode !== 'control' || !state.isConnected) return;
        if (e.key === 'F11') return; // Allow F11 browser fullscreen
        e.preventDefault();
        sendInputPayload({ type: 'keydown', vk: e.keyCode });
    };

    canvas.onkeyup = (e) => {
        if (state.mode !== 'control' || !state.isConnected) return;
        e.preventDefault();
        sendInputPayload({ type: 'keyup', vk: e.keyCode });
    };
}

async function sendInputPayload(payload) {
    if (!state.sessionId || state.mode !== 'control') return;
    try {
        await apiRequest(`/api/remote-desktop/input/${state.sessionId}`, {
            method: 'POST',
            body: JSON.stringify(payload)
        });
    } catch (err) {
        // Silently catch input forwarding jitter
    }
}
