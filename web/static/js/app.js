/**
 * VEYON OPS - Terminal Dashboard Frontend Scripts
 * Handles CSRF-authenticated API interactions, live refresh, and UI alerts.
 */

function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute('content') : '';
}

async function apiRequest(url, options = {}) {
    const headers = options.headers || {};
    if (!headers['Content-Type'] && !(options.body instanceof FormData)) {
        headers['Content-Type'] = 'application/json';
    }
    const token = getCsrfToken();
    if (token) {
        headers['X-CSRFToken'] = token;
    }
    options.headers = headers;

    const response = await fetch(url, options);
    const contentType = response.headers.get('content-type');

    if (contentType && contentType.includes('application/json')) {
        const data = await response.json();
        if (!response.ok) {
            throw new Error(data.error || data.details || `Request failed with status ${response.status}`);
        }
        return data;
    }

    if (!response.ok) {
        throw new Error(`Request failed with status ${response.status}`);
    }
    return response;
}

function showToast(message, type = 'success') {
    const container = document.getElementById('toast-container');
    if (!container) return;

    const toast = document.createElement('div');
    const colorClasses = type === 'success'
        ? 'border-emerald-500 text-emerald-400 bg-gray-900/90'
        : type === 'error'
        ? 'border-rose-500 text-rose-400 bg-gray-900/90'
        : 'border-amber-500 text-amber-400 bg-gray-900/90';

    toast.className = `border px-4 py-3 rounded shadow-lg text-sm font-mono flex items-center justify-between mb-2 transition-all duration-300 ${colorClasses}`;
    toast.innerHTML = `
        <div class="flex items-center space-x-2">
            <span class="font-bold">[${type.toUpperCase()}]</span>
            <span>${message}</span>
        </div>
        <button onclick="this.parentElement.remove()" class="ml-4 text-gray-500 hover:text-white">&times;</button>
    `;

    container.appendChild(toast);
    setTimeout(() => {
        toast.style.opacity = '0';
        setTimeout(() => toast.remove(), 300);
    }, 4500);
}
