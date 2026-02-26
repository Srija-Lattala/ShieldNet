const KEY_STORAGE = 'shieldnet_admin_key';
const activityEl = document.getElementById('activity');
const requestStatusEl = document.getElementById('requestStatus');

let lastMetrics = null;
let previousMetrics = null;
let pollHandle = null;
let refreshMs = 5000;
let pollingEnabled = true;

function getSavedKey() {
    return sessionStorage.getItem(KEY_STORAGE) || '';
}

function setSavedKey(value) {
    if (value) {
        sessionStorage.setItem(KEY_STORAGE, value);
    }
}

function clearSavedKey() {
    sessionStorage.removeItem(KEY_STORAGE);
}

function updateAuthStatus(message) {
    const status = document.getElementById('authStatus');
    if (message) {
        status.textContent = message;
        return;
    }
    const key = getSavedKey();
    status.textContent = key ? 'Admin key loaded for this session.' : 'No key saved.';
}

function appendActivity(message) {
    const timestamp = new Date().toLocaleTimeString();
    const item = document.createElement('li');
    item.textContent = '[' + timestamp + '] ' + message;
    activityEl.prepend(item);
    while (activityEl.children.length > 10) {
        activityEl.removeChild(activityEl.lastChild);
    }
}

function setText(id, value) {
    document.getElementById(id).textContent = new Intl.NumberFormat().format(value);
}

function updateDelta(id, current, previous) {
    const delta = current - previous;
    const node = document.getElementById(id);
    const sign = delta >= 0 ? '+' : '';
    node.textContent = sign + new Intl.NumberFormat().format(delta);
    node.classList.remove('up', 'down');
    if (delta > 0) {
        node.classList.add('up');
    }
    if (delta < 0) {
        node.classList.add('down');
    }
}

function setPollingState(enabled) {
    pollingEnabled = enabled;
    const liveState = document.getElementById('liveState');
    const toggleButton = document.getElementById('togglePolling');
    liveState.textContent = enabled ? 'Polling live' : 'Polling paused';
    toggleButton.textContent = enabled ? 'Pause' : 'Resume';
    if (enabled) {
        schedulePolling();
    } else if (pollHandle) {
        clearInterval(pollHandle);
        pollHandle = null;
    }
}

function schedulePolling() {
    if (pollHandle) {
        clearInterval(pollHandle);
    }
    if (pollingEnabled) {
        pollHandle = setInterval(loadMetrics, refreshMs);
    }
}

document.getElementById('saveKey').addEventListener('click', () => {
    const input = document.getElementById('adminKey');
    const value = (input.value || '').trim();
    if (value) {
        setSavedKey(value);
        input.value = '';
        appendActivity('Admin key saved in browser session.');
    }
    updateAuthStatus();
});

document.getElementById('clearKey').addEventListener('click', () => {
    clearSavedKey();
    updateAuthStatus();
    appendActivity('Admin key cleared.');
});

document.getElementById('copyMetrics').addEventListener('click', async () => {
    if (!lastMetrics) {
        updateAuthStatus('No metrics loaded yet.');
        return;
    }
    const payload = JSON.stringify(lastMetrics, null, 2);
    try {
        await navigator.clipboard.writeText(payload);
        updateAuthStatus('Metrics JSON copied to clipboard.');
    } catch (error) {
        updateAuthStatus('Clipboard blocked. Copy manually from console.');
        console.log(payload);
    }
});

document.getElementById('togglePolling').addEventListener('click', () => {
    setPollingState(!pollingEnabled);
});

document.getElementById('manualRefresh').addEventListener('click', () => {
    loadMetrics();
});

document.getElementById('intervalSelect').addEventListener('change', (event) => {
    refreshMs = Number(event.target.value || 5000);
    appendActivity('Refresh interval changed to ' + (refreshMs / 1000) + 's.');
    schedulePolling();
});

const defaultChartOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
        legend: { labels: { color: '#d6e8ff' } }
    },
    scales: {
        x: { ticks: { color: '#a6bed8' }, grid: { color: 'rgba(145,171,197,0.15)' } },
        y: { ticks: { color: '#a6bed8' }, grid: { color: 'rgba(145,171,197,0.15)' }, beginAtZero: true }
    }
};

const trafficCtx = document.getElementById('trafficChart').getContext('2d');
const trafficChart = new Chart(trafficCtx, {
    type: 'bar',
    data: {
        labels: ['Total', 'Blocked', 'Rate Limited', 'Threat Intel', 'Unique IPs'],
        datasets: [{
            label: 'Events',
            data: [0, 0, 0, 0, 0],
            backgroundColor: ['#58d68d', '#ff6b6b', '#f5b041', '#4ecdc4', '#90caf9'],
            borderRadius: 8,
            borderSkipped: false
        }]
    },
    options: defaultChartOptions
});

const mixCtx = document.getElementById('mixChart').getContext('2d');
const mixChart = new Chart(mixCtx, {
    type: 'doughnut',
    data: {
        labels: ['Allowed', 'Blocked', 'Rate Limited'],
        datasets: [{
            data: [1, 0, 0],
            backgroundColor: ['#58d68d', '#ff6b6b', '#f5b041'],
            borderColor: 'rgba(12, 22, 33, 0.95)',
            borderWidth: 3
        }]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
            legend: { labels: { color: '#d6e8ff' } }
        }
    }
});

async function loadFeedState(headers) {
    try {
        const response = await fetch('/health/ready', { cache: 'no-store', headers });
        if (!response.ok) {
            return;
        }
        const payload = await response.json();
        const feed = payload.threat_feed || {};
        const loaded = feed.loaded_ips || 0;
        document.getElementById('feedCount').textContent = new Intl.NumberFormat().format(loaded);
        document.getElementById('feedMeta').textContent =
            'Redis: ' + (payload.redis || 'unknown') + ' | Feed enabled: ' + String(feed.enabled ?? false);
    } catch (error) {
        document.getElementById('feedMeta').textContent = 'Feed snapshot unavailable.';
    }
}

async function loadMetrics() {
    requestStatusEl.textContent = 'Fetching metrics...';
    try {
        const headers = {};
        const key = getSavedKey();
        if (key) {
            headers['X-Admin-Key'] = key;
        }

        const response = await fetch('/metrics', { cache: 'no-store', headers });
        if (!response.ok) {
            if (response.status === 401) {
                updateAuthStatus('Unauthorized. Check your admin key.');
            } else {
                updateAuthStatus('Metrics error: HTTP ' + response.status);
            }
            requestStatusEl.textContent = 'Metrics fetch failed with HTTP ' + response.status + '.';
            return;
        }

        const data = await response.json();
        previousMetrics = lastMetrics;
        lastMetrics = data;
        document.getElementById('copyMetrics').disabled = false;

        const total = data.total_requests || 0;
        const blocked = data.blocked_requests || 0;
        const rate = data.rate_limited_requests || 0;
        const intel = data.threat_intel_blocks || 0;
        const unique = data.unique_ips || 0;
        const allowed = Math.max(total - blocked - rate, 0);

        setText('total', total);
        setText('blocked', blocked);
        setText('rate', rate);
        setText('intel', intel);

        const prev = previousMetrics || {
            total_requests: 0,
            blocked_requests: 0,
            rate_limited_requests: 0,
            threat_intel_blocks: 0,
        };
        updateDelta('delta-total', total, prev.total_requests || 0);
        updateDelta('delta-blocked', blocked, prev.blocked_requests || 0);
        updateDelta('delta-rate', rate, prev.rate_limited_requests || 0);
        updateDelta('delta-intel', intel, prev.threat_intel_blocks || 0);

        trafficChart.data.datasets[0].data = [total, blocked, rate, intel, unique];
        trafficChart.update('none');

        mixChart.data.datasets[0].data = [allowed, blocked, rate];
        mixChart.update('none');

        const nowText = new Date().toLocaleTimeString();
        document.getElementById('updated').textContent = 'Last update: ' + nowText;
        requestStatusEl.textContent =
            'OK. total=' + total + ', blocked=' + blocked + ', rate_limited=' + rate + ', threat_intel=' + intel;

        await loadFeedState(headers);

        if (!previousMetrics || blocked !== (previousMetrics.blocked_requests || 0)) {
            appendActivity('Blocked requests changed to ' + blocked + '.');
        }
    } catch (error) {
        document.getElementById('updated').textContent = 'Last update failed: ' + new Date().toLocaleTimeString();
        requestStatusEl.textContent = 'Metrics fetch failed: network or server error.';
    }
}

updateAuthStatus();
loadMetrics();
schedulePolling();
