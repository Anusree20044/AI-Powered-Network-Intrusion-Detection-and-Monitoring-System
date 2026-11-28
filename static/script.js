// Chart Initialization
const ctx = document.getElementById('trafficChart').getContext('2d');
const trafficChart = new Chart(ctx, {
    type: 'line',
    data: {
        labels: [],
        datasets: [
            {
                label: 'Download (Mbps)',
                data: [],
                borderColor: '#4ade80',
                backgroundColor: 'rgba(74, 222, 128, 0.1)',
                borderWidth: 2,
                tension: 0.4,
                fill: true
            },
            {
                label: 'Upload (Mbps)',
                data: [],
                borderColor: '#38bdf8',
                backgroundColor: 'rgba(56, 189, 248, 0.1)',
                borderWidth: 2,
                tension: 0.4,
                fill: true
            }
        ]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
            legend: {
                labels: { color: '#94a3b8' }
            }
        },
        scales: {
            y: {
                beginAtZero: true,
                grid: { color: 'rgba(255, 255, 255, 0.05)' },
                ticks: { color: '#94a3b8' }
            },
            x: {
                grid: { display: false },
                ticks: { display: false } // Hide time labels for cleaner look
            }
        }
    }
});

// Global Dashboard Cache
window.dashboardCache = null;

// Update Stats Function
async function updateStats() {
    try {
        if (!window.dashboardCache) return;
        const data = window.dashboardCache.stats;

        // Update DOM elements
        document.getElementById('download-speed').innerText = `${data.download_speed_mbps} Mbps`;
        document.getElementById('upload-speed').innerText = `${data.upload_speed_mbps} Mbps`;
        document.getElementById('download-pps').innerHTML = `<i class="fa-solid fa-bolt"></i> ${data.download_pps || 0} PPS`;
        document.getElementById('upload-pps').innerHTML = `<i class="fa-solid fa-bolt"></i> ${data.upload_pps || 0} PPS`;

        // Update Chart
        const now = new Date().toLocaleTimeString();
        if (trafficChart.data.labels.length > 20) {
            trafficChart.data.labels.shift();
            trafficChart.data.datasets[0].data.shift();
            trafficChart.data.datasets[1].data.shift();
        }

        trafficChart.data.labels.push(now);
        trafficChart.data.datasets[0].data.push(data.download_speed_mbps);
        trafficChart.data.datasets[1].data.push(data.upload_speed_mbps);
        trafficChart.update();

    } catch (error) {
        console.error('Error fetching stats:', error);
    }
}

// Check Alerts Function
async function updateAlerts() {
    try {
        if (!window.dashboardCache) return;
        const alerts = window.dashboardCache.alerts;
        const intrusions = window.dashboardCache.intrusions;
        const alertsList = document.getElementById('alerts-list');
        const threatCount = document.getElementById('threat-count');

        const totalThreats = alerts.length + intrusions.length;
        threatCount.innerText = `${totalThreats} Detected`;

        if (totalThreats > 0) {
            // Combine and sort alerts
            const allAlerts = [];
            alerts.forEach(a => allAlerts.push({ ...a, isIntrusion: false }));
            intrusions.forEach(i => allAlerts.push({ ...i, isIntrusion: true }));
            
            // Sort by descending timestamp (newest first)
            allAlerts.sort((a, b) => b.timestamp - a.timestamp);

            alertsList.innerHTML = '';
            
            allAlerts.forEach(alert => {
                const div = document.createElement('div');
                if (alert.isIntrusion) {
                    div.className = 'alert-item alert-intrusion';
                    div.setAttribute('data-intrusion', alert.timestamp);
                    div.innerHTML = `
                        <strong><i class="fa-solid fa-shield-halved"></i> ${alert.message}</strong>
                        <span class="time">${new Date(alert.timestamp * 1000).toLocaleTimeString()}</span>
                    `;
                } else {
                    div.className = 'alert-item';
                    div.innerHTML = `
                        <strong>${alert.message}</strong>
                        <span class="time">${new Date(alert.timestamp * 1000).toLocaleTimeString()}</span>
                    `;
                }
                alertsList.appendChild(div);
            });
        }
    } catch (error) {
        console.error('Error fetching alerts:', error);
    }
}

// Update Devices Function
async function updateDevices() {
    try {
        if (!window.dashboardCache) return;
        const data = window.dashboardCache.devices_data;
        const deviceList = document.getElementById('device-list');
        const deviceCount = document.getElementById('device-count');

        // Check if hotspot is active
        if (data.hotspot_active === false) {
            deviceCount.innerText = 'Inactive';
            deviceList.innerHTML = `
                <div class="empty-state network-inactive">
                    <i class="fa-solid fa-wifi" style="font-size: 2.5rem; color: #f87171; margin-bottom: 12px; opacity: 0.7;"></i>
                    <div style="font-size: 1.1rem; font-weight: 600; color: #f87171; margin-bottom: 8px;">Hotspot Not Active</div>
                    <div style="color: #94a3b8; font-size: 0.85rem; line-height: 1.5;">Turn on your laptop's mobile hotspot to monitor connected devices.</div>
                </div>
            `;
            if (window.topology) {
                window.topology.updateDevices([]);
            }
            return;
        }

        deviceCount.innerText = `${data.count} Device${data.count !== 1 ? 's' : ''}`;

        // Feed data to topology graph if it exists
        if (window.topology && data.devices) {
            window.topology.updateDevices(data.devices);
        }

        if (data.devices && data.devices.length > 0) {
            deviceList.innerHTML = '';
            data.devices.forEach(device => {
                const div = document.createElement('div');
                div.className = 'device-item';

                let statusClass = 'status-unknown';
                let statusIcon = 'fa-question-circle';
                if (device.status === 'trusted') {
                    statusClass = 'status-trusted';
                    statusIcon = 'fa-check-circle';
                } else if (device.status === 'blocked') {
                    statusClass = 'status-blocked';
                    statusIcon = 'fa-ban';
                }

                // Online/Offline indicator
                const isOnline = device.online !== false; // Default to online if not specified
                const onlineClass = isOnline ? 'online' : 'offline';
                const onlineIcon = isOnline ? 'fa-circle' : 'fa-circle-xmark';
                const onlineText = isOnline ? 'Online' : 'Offline';

                // Determine display name (custom name takes priority)
                const displayName = device.custom_name || device.hostname || 'Unknown Device';
                const hasCustomName = !!device.custom_name;

                div.innerHTML = `
                    <div class="device-info">
                        <div class="device-icon"><i class="fa-solid fa-laptop"></i></div>
                        <div class="device-details">
                            <strong>${displayName}${hasCustomName ? ' <i class="fa-solid fa-tag" style="font-size: 0.7rem; color: var(--accent-purple);"></i>' : ''}</strong>
                            ${hasCustomName ? `<span class="device-original-name">${device.hostname || 'Unknown Device'}</span>` : ''}
                            <span class="device-vendor">${device.vendor || 'Unknown Vendor'}</span>
                            <span class="device-meta">IP: ${device.ip} | MAC: ${device.mac}</span>
                            <span class="device-online ${onlineClass}">
                                <i class="fa-solid ${onlineIcon}"></i> ${onlineText}
                            </span>
                        </div>
                    </div>
                    <div class="device-status ${statusClass}">
                        <i class="fa-solid ${statusIcon}"></i> ${device.status}
                    </div>
                    <div class="device-actions">
                        <button class="btn-rename" onclick="renameDevice('${device.mac}', '${displayName.replace(/'/g, "\\'")}')"><i class="fa-solid fa-pen"></i></button>
                        ${device.status !== 'trusted' ? `<button class="btn-trust" onclick="trustDevice('${device.mac}')">Trust</button>` : ''}
                        ${device.status !== 'blocked' ? `<button class="btn-block" onclick="blockDevice('${device.mac}')">Block</button>` : ''}
                        ${device.status === 'blocked' ? `<button class="btn-unblock" onclick="unblockDevice('${device.mac}')">Unblock</button>` : ''}
                    </div>
                `;
                deviceList.appendChild(div);
            });
        } else {
            deviceList.innerHTML = '<div class="empty-state">No devices detected</div>';
        }
    } catch (error) {
        console.error('Error fetching devices:', error);
    }
}

// Update Intrusions Function - merged into updateAlerts

// Trust Device Function
window.trustDevice = async function (mac) {
    try {
        const response = await fetch('/api/devices/trust', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ mac })
        });
        const result = await response.json();
        if (result.status === 'success') {
            updateDevices();
        }
    } catch (error) {
        console.error('Error trusting device:', error);
    }
};

// Block Device Function
window.blockDevice = async function (mac) {
    try {
        const response = await fetch('/api/devices/block', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ mac })
        });
        const result = await response.json();
        if (result.status === 'success') {
            updateDevices();
        }
    } catch (error) {
        console.error('Error blocking device:', error);
    }
};

// Unblock Device Function
window.unblockDevice = async function (mac) {
    if (!confirm('Are you sure you want to unblock this device? It will be marked as "unknown".')) return;
    try {
        const response = await fetch('/api/devices/unblock', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ mac })
        });
        const result = await response.json();
        if (result.status === 'success') {
            updateDevices();
        }
    } catch (error) {
        console.error('Error unblocking device:', error);
    }
};

// Rename Device Function
window.renameDevice = async function (mac, currentName) {
    const newName = prompt(`Enter a custom name for this device:`, currentName);
    if (newName && newName.trim() !== '' && newName !== currentName) {
        try {
            const response = await fetch('/api/devices/rename', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ mac, name: newName.trim() })
            });
            const result = await response.json();
            if (result.status === 'success') {
                updateDevices();
            }
        } catch (error) {
            console.error('Error renaming device:', error);
        }
    }
};


// Navigation Logic
const navDashboard = document.getElementById('nav-dashboard');
const navAlerts = document.getElementById('nav-alerts');
const navHistory = document.getElementById('nav-history');

const dashboardView = document.getElementById('dashboard-view');
const historyView = document.getElementById('history-view');

function hideAllViews() {
    dashboardView.classList.add('hidden');
    if (historyView) historyView.classList.add('hidden');

    navDashboard.classList.remove('active');
    if (navHistory) navHistory.classList.remove('active');
}

function showDashboard() {
    hideAllViews();
    dashboardView.classList.remove('hidden');
    navDashboard.classList.add('active');
}

function showHistory() {
    hideAllViews();
    historyView.classList.remove('hidden');
    navHistory.classList.add('active');
    fetchHistory();
}

let currentSessionId = null;

window.showCurrentSessionLogs = function() {
    document.getElementById('tab-current-session').classList.add('active');
    document.getElementById('tab-previous-sessions').classList.remove('active');
    document.getElementById('sessions-list-container').classList.add('hidden');
    document.getElementById('history-log-container').classList.remove('hidden');
    document.getElementById('viewing-session-label').classList.add('hidden');
    
    currentSessionId = null;
    fetchHistory();
};

window.showPreviousSessionsList = async function() {
    document.getElementById('tab-previous-sessions').classList.add('active');
    document.getElementById('tab-current-session').classList.remove('active');
    document.getElementById('history-log-container').classList.add('hidden');
    document.getElementById('sessions-list-container').classList.remove('hidden');
    
    try {
        const response = await fetch('/api/sessions');
        const sessions = await response.json();
        
        const sessionsList = document.getElementById('sessions-list');
        sessionsList.innerHTML = '';
        
        if (sessions.length === 0) {
            sessionsList.innerHTML = '<div class="empty-state">No previous sessions found.</div>';
            return;
        }
        
        sessions.forEach(session => {
            const div = document.createElement('div');
            div.className = 'device-item'; 
            div.style.cursor = 'pointer';
            div.onclick = () => viewSessionLogs(session.id, session.start_time);
            div.innerHTML = `
                <div class="device-info">
                    <div class="device-icon" style="background: rgba(192, 132, 252, 0.2); color: var(--accent-purple);"><i class="fa-solid fa-server"></i></div>
                    <div class="device-details">
                        <strong>Session #${session.id}</strong>
                        <span class="device-meta">Started: ${session.start_time}</span>
                    </div>
                </div>
                <div class="device-actions">
                    <button class="btn-trust">View Logs</button>
                </div>
            `;
            sessionsList.appendChild(div);
        });
    } catch(e) {
        console.error(e);
    }
};

window.viewSessionLogs = async function(sessionId, timeStr) {
    document.getElementById('sessions-list-container').classList.add('hidden');
    document.getElementById('history-log-container').classList.remove('hidden');
    
    document.getElementById('viewing-session-label').classList.remove('hidden');
    document.getElementById('session-datetime-label').innerText = timeStr;
    
    currentSessionId = sessionId;
    
    try {
        const response = await fetch('/api/system-logs/' + sessionId);
        const history = await response.json();
        renderHistoryTable(history);
    } catch(e) {
        console.error(e);
    }
};

async function fetchHistory() {
    try {
        if (currentSessionId !== null) return; // we are viewing a past session, don't overwrite
        if (!window.dashboardCache) return;
        const history = window.dashboardCache.history;
        renderHistoryTable(history);
    } catch (error) {
        console.error('Error fetching history:', error);
    }
}

function renderHistoryTable(history) {
    const tbody = document.getElementById('history-table-body');
    tbody.innerHTML = '';

    if (!history || history.length === 0) {
        tbody.innerHTML = '<tr><td colspan="3" class="empty-state">No logs found for this session.</td></tr>';
        return;
    }

    history.forEach(item => {
        let statusClass = 'status-info'; // default yellow
        if (item.level === 'INFO') statusClass = 'status-info';
        else if (item.level === 'NEW DEVICE') statusClass = 'status-new';
        else if (item.level === 'BLOCKED' || item.level === 'WARNING' || item.level === 'ERROR' || item.level === 'CRITICAL') statusClass = 'status-danger';
        else if (item.level === 'TRUSTED') statusClass = 'status-trusted';

        const tr = document.createElement('tr');
        tr.innerHTML = `
            <td style="white-space: nowrap;">${item.timestamp}</td>
            <td><span class="status-badge ${statusClass}">${item.level}</span></td>
            <td>${item.message}</td>
        `;
        tbody.appendChild(tr);
    });
}

// Detail view is no longer needed since we display flat logs
window.viewDetail = function (id) {
    // legacy support if any buttons linger
};

if (navDashboard) {
    navDashboard.addEventListener('click', (e) => {
        e.preventDefault();
        showDashboard();
    });
}

if (navHistory) {
    navHistory.addEventListener('click', (e) => {
        e.preventDefault();
        showHistory();
    });
}

if (navAlerts) {
    navAlerts.addEventListener('click', () => {
        showDashboard();
    });
}

// Notification System
let knownDeviceMacs = new Set();
let isFirstLoad = true;

function requestNotificationPermission() {
    if (!("Notification" in window)) {
        console.log("This browser does not support desktop notification");
        return;
    }

    if (Notification.permission !== "granted" && Notification.permission !== "denied") {
        Notification.requestPermission().then(function (permission) {
            if (permission === "granted") {
                new Notification("Network Monitor", {
                    body: "Notifications enabled! You will be alerted when new devices join.",
                    icon: "/static/favicon.ico"
                });
            }
        });
    }
}

function sendNotification(title, body, icon = null) {
    if (Notification.permission === "granted") {
        new Notification(title, {
            body: body,
            icon: icon || "/static/favicon.ico"
        });
    }
}

// Modify updateDevices to track new devices
const originalUpdateDevices = updateDevices;
updateDevices = async function () {
    try {
        if (!window.dashboardCache) return;
        const data = window.dashboardCache.devices_data;

        // Check for new devices
        if (data.devices) {
            data.devices.forEach(device => {
                if (!knownDeviceMacs.has(device.mac)) {
                    knownDeviceMacs.add(device.mac);

                    // Don't notify on first load (to avoid spamming for existing devices)
                    if (!isFirstLoad) {
                        const name = device.custom_name || device.hostname || "Unknown Device";
                        sendNotification(
                            "New Device Detected!",
                            `${name} (${device.ip}) joined the network.`
                        );
                    }
                }
            });
            isFirstLoad = false;
        }

        // Call original function to update UI
        // We need to duplicate the logic here because we can't easily hook into the middle of the original function
        // and we want to preserve the UI updating logic
        const deviceList = document.getElementById('device-list');
        const deviceCount = document.getElementById('device-count');

        // Check if hotspot is active
        if (data.hotspot_active === false) {
            deviceCount.innerText = 'Inactive';
            deviceList.innerHTML = `
                <div class="empty-state network-inactive">
                    <i class="fa-solid fa-wifi" style="font-size: 2.5rem; color: #f87171; margin-bottom: 12px; opacity: 0.7;"></i>
                    <div style="font-size: 1.1rem; font-weight: 600; color: #f87171; margin-bottom: 8px;">Hotspot Not Active</div>
                    <div style="color: #94a3b8; font-size: 0.85rem; line-height: 1.5;">Turn on your laptop's mobile hotspot to monitor connected devices.</div>
                </div>
            `;
            if (window.topology) {
                window.topology.updateDevices([]);
            }
            return;
        }

        deviceCount.innerText = `${data.count} Device${data.count !== 1 ? 's' : ''}`;

        if (data.devices && data.devices.length > 0) {
            deviceList.innerHTML = '';
            data.devices.forEach(device => {
                const div = document.createElement('div');
                div.className = 'device-item';

                let statusClass = 'status-unknown';
                let statusIcon = 'fa-question-circle';
                if (device.status === 'trusted') {
                    statusClass = 'status-trusted';
                    statusIcon = 'fa-check-circle';
                } else if (device.status === 'blocked') {
                    statusClass = 'status-blocked';
                    statusIcon = 'fa-ban';
                }

                // Online/Offline indicator
                const isOnline = device.online !== false; // Default to online if not specified
                const onlineClass = isOnline ? 'online' : 'offline';
                const onlineIcon = isOnline ? 'fa-circle' : 'fa-circle-xmark';
                const onlineText = isOnline ? 'Online' : 'Offline';

                // Determine display name (custom name takes priority)
                const displayName = device.custom_name || device.hostname || 'Unknown Device';
                const hasCustomName = !!device.custom_name;

                div.innerHTML = `
                    <div class="device-info">
                        <div class="device-icon"><i class="fa-solid fa-laptop"></i></div>
                        <div class="device-details">
                            <strong>${displayName}${hasCustomName ? ' <i class="fa-solid fa-tag" style="font-size: 0.7rem; color: var(--accent-purple);"></i>' : ''}</strong>
                            ${hasCustomName ? `<span class="device-original-name">${device.hostname || 'Unknown Device'}</span>` : ''}
                            <span class="device-vendor">${device.vendor || 'Unknown Vendor'}</span>
                            <span class="device-meta">IP: ${device.ip} | MAC: ${device.mac}</span>
                            <span class="device-online ${onlineClass}">
                                <i class="fa-solid ${onlineIcon}"></i> ${onlineText}
                            </span>
                        </div>
                    </div>
                    <div class="device-status ${statusClass}">
                        <i class="fa-solid ${statusIcon}"></i> ${device.status}
                    </div>
                    <div class="device-actions">
                        <button class="btn-rename" onclick="renameDevice('${device.mac}', '${displayName.replace(/'/g, "\\'")}')"><i class="fa-solid fa-pen"></i></button>
                        ${device.vendor !== 'This Device' && device.status !== 'trusted' ? `<button class="btn-trust" onclick="trustDevice('${device.mac}')">Trust</button>` : ''}
                        ${device.vendor !== 'This Device' && device.status !== 'blocked' ? `<button class="btn-block" onclick="blockDevice('${device.mac}')">Block</button>` : ''}
                        ${device.vendor !== 'This Device' && device.status === 'blocked' ? `<button class="btn-unblock" onclick="unblockDevice('${device.mac}')">Unblock</button>` : ''}
                    </div>
                `;
                deviceList.appendChild(div);
            });
        } else {
            deviceList.innerHTML = '<div class="empty-state">No devices detected</div>';
        }

        // Update topology graph with new devices
        if (window.topology) {
            window.topology.updateDevices(data.devices || []);
        }

    } catch (error) {
        console.error('Error fetching devices:', error);
    }
};

// Initialize notifications
requestNotificationPermission();

// ============= Network Topology Graph =============
class NetworkTopology {
    constructor(canvasId, tooltipId) {
        this.canvas = document.getElementById(canvasId);
        this.ctx = this.canvas.getContext('2d');
        this.tooltip = document.getElementById(tooltipId);
        this.devices = [];
        this.nodes = [];
        this.serverNode = null;
        this.time = 0;
        this.hoveredNode = null;
        this.dpr = window.devicePixelRatio || 1;
        this.width = 0;
        this.height = 0;

        this.colors = {
            trusted: { fill: '#4ade80', glow: 'rgba(74, 222, 128, 0.35)', line: 'rgba(74, 222, 128, 0.5)' },
            blocked: { fill: '#f87171', glow: 'rgba(248, 113, 113, 0.35)', line: 'rgba(248, 113, 113, 0.5)' },
            unknown: { fill: '#fbbf24', glow: 'rgba(251, 191, 36, 0.35)', line: 'rgba(251, 191, 36, 0.5)' },
            server:  { fill: '#38bdf8', glow: 'rgba(56, 189, 248, 0.3)',  line: 'rgba(56, 189, 248, 0.5)' }
        };

        this._resize();
        this._bindEvents();
        this._animate();
    }

    _resize() {
        const rect = this.canvas.parentElement.getBoundingClientRect();
        this.canvas.width = rect.width * this.dpr;
        this.canvas.height = rect.height * this.dpr;
        this.canvas.style.width = rect.width + 'px';
        this.canvas.style.height = rect.height + 'px';
        this.ctx.setTransform(this.dpr, 0, 0, this.dpr, 0, 0);
        this.width = rect.width;
        this.height = rect.height;
        this._layoutNodes();
    }

    _bindEvents() {
        window.addEventListener('resize', () => this._resize());

        this.canvas.addEventListener('mousemove', (e) => {
            const rect = this.canvas.getBoundingClientRect();
            const mx = e.clientX - rect.left;
            const my = e.clientY - rect.top;
            this._handleHover(mx, my, e.clientX, e.clientY, rect);
        });

        this.canvas.addEventListener('mouseleave', () => {
            this.hoveredNode = null;
            this.tooltip.style.display = 'none';
            this.canvas.style.cursor = 'default';
        });

        this.canvas.addEventListener('click', () => {
            if (this.hoveredNode && this.hoveredNode !== this.serverNode) {
                const device = this.hoveredNode.device;
                if (device.status === 'blocked') {
                    window.trustDevice(device.mac);
                } else {
                    window.blockDevice(device.mac);
                }
            }
        });
    }

    _handleHover(mx, my, clientX, clientY, canvasRect) {
        let found = null;
        const allNodes = this.serverNode ? [this.serverNode, ...this.nodes] : this.nodes;
        for (const node of allNodes) {
            const dx = mx - node.x, dy = my - node.y;
            if (dx * dx + dy * dy <= (node.radius + 8) ** 2) { found = node; break; }
        }
        if (found) {
            this.hoveredNode = found;
            this.canvas.style.cursor = found === this.serverNode ? 'default' : 'pointer';
            this._showTooltip(found, clientX, clientY, canvasRect);
        } else {
            this.hoveredNode = null;
            this.tooltip.style.display = 'none';
            this.canvas.style.cursor = 'default';
        }
    }

    _showTooltip(node, clientX, clientY, canvasRect) {
        const d = node.device;
        const isServer = node === this.serverNode;
        let sColor = '#fbbf24', sBg = 'rgba(251,191,36,0.2)';
        if (d.status === 'trusted') { sColor = '#4ade80'; sBg = 'rgba(74,222,128,0.2)'; }
        else if (d.status === 'blocked') { sColor = '#f87171'; sBg = 'rgba(248,113,113,0.2)'; }

        const name = d.custom_name || d.hostname || 'Unknown Device';
        this.tooltip.innerHTML = `
            <div class="tt-name">${isServer ? '🖥️ ' : '📱 '}${name}</div>
            <div class="tt-row"><span>IP</span><span>${d.ip}</span></div>
            <div class="tt-row"><span>MAC</span><span>${d.mac}</span></div>
            <div class="tt-row"><span>Vendor</span><span>${d.vendor || 'Unknown'}</span></div>
            <div class="tt-status" style="background:${sBg};color:${sColor}">${d.status.toUpperCase()}</div>
            ${!isServer ? `<div style="margin-top:8px;font-size:0.75rem;color:#64748b">Click to ${d.status === 'blocked' ? 'trust' : 'block'}</div>` : ''}
        `;
        this.tooltip.style.display = 'block';

        let tipX = clientX - canvasRect.left + 16;
        let tipY = clientY - canvasRect.top - 10;
        const tipW = this.tooltip.offsetWidth, tipH = this.tooltip.offsetHeight;
        if (tipX + tipW > this.width - 10) tipX = clientX - canvasRect.left - tipW - 16;
        if (tipY + tipH > this.height - 10) tipY = this.height - tipH - 10;
        if (tipY < 10) tipY = 10;
        this.tooltip.style.left = tipX + 'px';
        this.tooltip.style.top = tipY + 'px';
    }

    updateDevices(devices) {
        this.devices = devices || [];
        this._layoutNodes();
    }

    _layoutNodes() {
        if (!this.width || !this.height) return;
        const cx = this.width / 2, cy = this.height / 2;

        // Server node
        const serverDev = this.devices.find(d => d.vendor === 'This Device');
        const serverData = serverDev || { ip: 'Gateway', mac: '', hostname: 'Server', vendor: 'This Device', status: 'trusted' };
        if (!this.serverNode) {
            this.serverNode = { x: cx, y: cy, targetX: cx, targetY: cy, device: serverData, radius: 32 };
        } else {
            this.serverNode.targetX = cx;
            this.serverNode.targetY = cy;
            this.serverNode.device = serverData;
        }

        // Device nodes in orbit
        const others = this.devices.filter(d => d.vendor !== 'This Device');
        const count = others.length;
        const orbitR = Math.max(100, Math.min(this.width, this.height) * 0.33, 120);
        const newNodes = [];

        others.forEach((device, i) => {
            const angle = (2 * Math.PI * i / Math.max(count, 1)) - Math.PI / 2;
            const tx = cx + orbitR * Math.cos(angle);
            const ty = cy + orbitR * Math.sin(angle);

            const existing = this.nodes.find(n => n.device.mac === device.mac);
            if (existing) {
                existing.targetX = tx;
                existing.targetY = ty;
                existing.device = device;
                newNodes.push(existing);
            } else {
                newNodes.push({ x: cx, y: cy, targetX: tx, targetY: ty, device, radius: 22 });
            }
        });
        this.nodes = newNodes;
    }

    _animate() {
        // Auto-resize if container dimensions change or become visible
        const rect = this.canvas.parentElement.getBoundingClientRect();
        if (Math.abs(rect.width - this.width) > 1 || Math.abs(rect.height - this.height) > 1) {
            this._resize();
        }

        this.time += 0.02;
        // Lerp positions
        const all = this.serverNode ? [this.serverNode, ...this.nodes] : this.nodes;
        for (const n of all) {
            n.x += (n.targetX - n.x) * 0.06;
            n.y += (n.targetY - n.y) * 0.06;
        }
        this._draw();
        requestAnimationFrame(() => this._animate());
    }

    _draw() {
        const ctx = this.ctx;
        ctx.clearRect(0, 0, this.width, this.height);
        if (!this.serverNode) return;

        const sx = this.serverNode.x, sy = this.serverNode.y;

        // Orbit ring
        if (this.nodes.length > 0) {
            const dx = this.nodes[0].targetX - this.serverNode.targetX;
            const dy = this.nodes[0].targetY - this.serverNode.targetY;
            ctx.beginPath();
            ctx.arc(sx, sy, Math.sqrt(dx * dx + dy * dy), 0, Math.PI * 2);
            ctx.strokeStyle = 'rgba(255,255,255,0.04)';
            ctx.lineWidth = 1;
            ctx.stroke();
        }

        // Connections
        for (const node of this.nodes) this._drawConnection(ctx, sx, sy, node);
        // Device nodes
        for (const node of this.nodes) this._drawDeviceNode(ctx, node);
        // Server node (on top)
        this._drawServerNode(ctx, this.serverNode);
    }

    _drawConnection(ctx, sx, sy, node) {
        const status = node.device.status || 'unknown';
        const colors = this.colors[status] || this.colors.unknown;
        const blocked = status === 'blocked';

        ctx.save();
        const grad = ctx.createLinearGradient(sx, sy, node.x, node.y);
        grad.addColorStop(0, this.colors.server.line);
        grad.addColorStop(1, colors.line);

        ctx.beginPath();
        ctx.moveTo(sx, sy);
        ctx.lineTo(node.x, node.y);
        ctx.strokeStyle = grad;
        ctx.lineWidth = blocked ? 1.5 : 2;

        if (blocked) {
            ctx.setLineDash([4, 8]);
            ctx.lineDashOffset = this.time * 30;
        }
        ctx.stroke();

        // Flowing particles (non-blocked)
        if (!blocked) {
            const dx = node.x - sx, dy = node.y - sy;
            for (let i = 0; i < 3; i++) {
                const t = ((this.time * 0.5 + i / 3) % 1);
                ctx.beginPath();
                ctx.arc(sx + dx * t, sy + dy * t, 2, 0, Math.PI * 2);
                ctx.fillStyle = colors.fill;
                ctx.globalAlpha = 0.7 * (1 - Math.abs(t - 0.5) * 2);
                ctx.fill();
                ctx.globalAlpha = 1;
            }
        }

        // Blocked X at midpoint
        if (blocked) {
            const mx = (sx + node.x) / 2, my = (sy + node.y) / 2, s = 6;
            ctx.setLineDash([]);
            ctx.beginPath();
            ctx.moveTo(mx - s, my - s); ctx.lineTo(mx + s, my + s);
            ctx.moveTo(mx + s, my - s); ctx.lineTo(mx - s, my + s);
            ctx.strokeStyle = '#f87171';
            ctx.lineWidth = 2.5;
            ctx.stroke();
        }
        ctx.restore();
    }

    _drawServerNode(ctx, node) {
        const { x, y, radius } = node;
        const hovered = this.hoveredNode === node;

        // Pulsing glow
        const pr = radius + 8 + Math.sin(this.time * 2) * 4;
        const gg = ctx.createRadialGradient(x, y, radius, x, y, pr + 12);
        gg.addColorStop(0, 'rgba(56,189,248,0.25)');
        gg.addColorStop(1, 'rgba(56,189,248,0)');
        ctx.beginPath(); ctx.arc(x, y, pr + 12, 0, Math.PI * 2); ctx.fillStyle = gg; ctx.fill();

        // Ring
        ctx.beginPath(); ctx.arc(x, y, radius + 3, 0, Math.PI * 2);
        ctx.strokeStyle = hovered ? '#38bdf8' : 'rgba(56,189,248,0.5)';
        ctx.lineWidth = 2; ctx.stroke();

        // Circle
        const g = ctx.createRadialGradient(x - 6, y - 6, 0, x, y, radius);
        g.addColorStop(0, '#60a5fa'); g.addColorStop(1, '#2563eb');
        ctx.beginPath(); ctx.arc(x, y, radius, 0, Math.PI * 2); ctx.fillStyle = g; ctx.fill();

        // Laptop icon
        ctx.save();
        ctx.strokeStyle = '#fff'; ctx.lineWidth = 1.8; ctx.lineCap = 'round';
        ctx.strokeRect(x - 9, y - 9, 18, 12);
        ctx.beginPath(); ctx.moveTo(x - 13, y + 5); ctx.lineTo(x + 13, y + 5); ctx.stroke();
        ctx.restore();

        // Labels
        ctx.fillStyle = '#e2e8f0'; ctx.font = '600 11px Outfit, sans-serif'; ctx.textAlign = 'center';
        ctx.fillText('Server', x, y + radius + 18);
        ctx.fillStyle = '#64748b'; ctx.font = '10px Outfit, sans-serif';
        ctx.fillText(node.device.ip, x, y + radius + 30);
    }

    _drawDeviceNode(ctx, node) {
        const { x, y, radius, device } = node;
        const status = device.status || 'unknown';
        const colors = this.colors[status] || this.colors.unknown;
        const hovered = this.hoveredNode === node;
        const blocked = status === 'blocked';

        // Glow
        const gr = radius + (hovered ? 14 : 8);
        const gg = ctx.createRadialGradient(x, y, radius * 0.5, x, y, gr);
        gg.addColorStop(0, colors.glow); gg.addColorStop(1, 'rgba(0,0,0,0)');
        ctx.beginPath(); ctx.arc(x, y, gr, 0, Math.PI * 2); ctx.fillStyle = gg; ctx.fill();

        if (hovered) {
            ctx.beginPath(); ctx.arc(x, y, radius + 3, 0, Math.PI * 2);
            ctx.strokeStyle = colors.fill; ctx.lineWidth = 2; ctx.stroke();
        }

        // Circle
        const g = ctx.createRadialGradient(x - 4, y - 4, 0, x, y, radius);
        if (blocked) { g.addColorStop(0, '#ef4444'); g.addColorStop(1, '#991b1b'); }
        else if (status === 'trusted') { g.addColorStop(0, '#4ade80'); g.addColorStop(1, '#15803d'); }
        else { g.addColorStop(0, '#fbbf24'); g.addColorStop(1, '#b45309'); }
        ctx.beginPath(); ctx.arc(x, y, radius, 0, Math.PI * 2); ctx.fillStyle = g; ctx.fill();

        // Phone icon
        ctx.save();
        ctx.strokeStyle = '#fff'; ctx.lineWidth = 1.5; ctx.lineCap = 'round';
        ctx.beginPath(); ctx.roundRect(x - 4.5, y - 7, 9, 14, 2); ctx.stroke();
        ctx.beginPath(); ctx.moveTo(x - 2.5, y + 4); ctx.lineTo(x + 2.5, y + 4); ctx.stroke();
        ctx.restore();

        // Blocked overlay
        if (blocked) {
            ctx.save(); ctx.globalAlpha = 0.7;
            ctx.beginPath(); ctx.arc(x, y, radius, 0, Math.PI * 2);
            ctx.strokeStyle = '#fff'; ctx.lineWidth = 2; ctx.stroke();
            const s = radius * 0.6;
            ctx.beginPath(); ctx.moveTo(x - s, y - s); ctx.lineTo(x + s, y + s);
            ctx.strokeStyle = '#fff'; ctx.lineWidth = 2; ctx.stroke();
            ctx.restore();
        }

        // Labels
        const name = device.custom_name || device.hostname || 'Unknown';
        const dName = name.length > 14 ? name.substring(0, 12) + '..' : name;
        ctx.fillStyle = hovered ? '#e2e8f0' : '#94a3b8';
        ctx.font = `${hovered ? '600' : '500'} 10px Outfit, sans-serif`;
        ctx.textAlign = 'center';
        ctx.fillText(dName, x, y + radius + 16);
        ctx.fillStyle = '#64748b'; ctx.font = '9px Outfit, sans-serif';
        ctx.fillText(device.ip, x, y + radius + 27);
    }
}

// Initialize topology
window.topology = new NetworkTopology('topologyCanvas', 'topology-tooltip');
// Topology nav link - scrolls to topology section
const navTopology = document.getElementById('nav-topology');
if (navTopology) {
    navTopology.addEventListener('click', (e) => {
        e.preventDefault();
        showDashboard();
        setTimeout(() => {
            const el = document.querySelector('.topology-container');
            if (el) el.scrollIntoView({ behavior: 'smooth', block: 'center' });
        }, 100);
    });
}

// Start polling API endpoints with the consolidated dashboard-sync
async function syncDashboard() {
    try {
        const response = await fetch('/api/dashboard-sync', { cache: 'no-store' });
        window.dashboardCache = await response.json();
        
        updateStats();
        updateAlerts();
        updateDevices();
        fetchHistory();
    } catch (error) {
        console.error('Error syncing dashboard:', error);
    }
}

// Poll once every 2 seconds
setInterval(syncDashboard, 2000);
syncDashboard();
