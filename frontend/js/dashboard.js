let trafficChart, protocolChart, topTalkersChart, alertTimelineChart;
const chartsAvailable = typeof Chart !== 'undefined';
const MAX_POINTS = 60;
const labels = [], packetRates = [], byteRates = [];

// ============== CANVAS BACKGROUND ==============

function initBg() {
    const c = document.getElementById('bgCanvas');
    const ctx = c.getContext('2d');
    let w, h;

    function resize() {
        w = c.width = window.innerWidth;
        h = c.height = window.innerHeight;
    }
    resize();
    window.addEventListener('resize', resize);

    const cells = [];
    const spacing = 60;
    const cols = Math.ceil(w / spacing) + 2;
    const rows = Math.ceil(h / spacing) + 2;
    for (let r = 0; r < rows; r++) {
        for (let col = 0; col < cols; col++) {
            const x = col * spacing + (r % 2) * (spacing / 2);
            const y = r * spacing * 0.86;
            cells.push({
                x, y,
                phase: Math.random() * Math.PI * 2,
                speed: 0.0003 + Math.random() * 0.0004,
                amp: 3 + Math.random() * 4,
                connections: []
            });
        }
    }

    // Precompute connections (within range)
    for (let i = 0; i < cells.length; i++) {
        for (let j = i + 1; j < cells.length; j++) {
            const dx = cells[i].x - cells[j].x;
            const dy = cells[i].y - cells[j].y;
            if (dx * dx + dy * dy < 10000) {
                cells[i].connections.push(j);
                cells[j].connections.push(i);
            }
        }
    }

    // Data particles
    const particles = [];
    for (let i = 0; i < 12; i++) {
        particles.push({
            x: Math.random() * w, y: Math.random() * h,
            vx: (Math.random() - 0.5) * 0.4,
            vy: (Math.random() - 0.5) * 0.4,
            life: Math.random() * 200 + 100
        });
    }

    let time = 0;
    function draw() {
        time++;
        ctx.clearRect(0, 0, w, h);

        // Draw grid
        ctx.strokeStyle = 'rgba(0, 200, 255, 0.015)';
        ctx.lineWidth = 0.5;
        for (let i = 0; i < cells.length; i++) {
            const c2 = cells[i];
            const ox = Math.sin(time * c2.speed + c2.phase) * c2.amp;
            const oy = Math.cos(time * c2.speed * 0.7 + c2.phase) * c2.amp;
            const px = c2.x + ox;
            const py = c2.y + oy;

            for (const ni of c2.connections) {
                if (ni > i) {
                    const nc = cells[ni];
                    const nox = Math.sin(time * nc.speed + nc.phase) * nc.amp;
                    const noy = Math.cos(time * nc.speed * 0.7 + nc.phase) * nc.amp;
                    ctx.beginPath();
                    ctx.moveTo(px, py);
                    ctx.lineTo(nc.x + nox, nc.y + noy);
                    ctx.stroke();
                }
            }
        }

        // Draw particles
        for (const p of particles) {
            p.x += p.vx;
            p.y += p.vy;
            if (p.x < 0 || p.x > w) p.vx *= -1;
            if (p.y < 0 || p.y > h) p.vy *= -1;

            ctx.fillStyle = 'rgba(0, 200, 255, 0.15)';
            ctx.beginPath();
            ctx.arc(p.x, p.y, 1.5, 0, Math.PI * 2);
            ctx.fill();
        }

        requestAnimationFrame(draw);
    }
    draw();
}

// ============== CHARTS ==============

const chartOpts = {
    responsive: true, maintainAspectRatio: false,
    interaction: { intersect: false, mode: 'index' },
    plugins: { legend: { display: false } },
    scales: {
        x: { display: true,
            grid: { color: 'rgba(0,200,255,0.03)', drawBorder: false },
            ticks: { color: 'rgba(100,150,200,0.2)', maxTicksLimit: 8, font: { size: 9, family: 'monospace' } }
        },
        y: { position: 'left',
            grid: { color: 'rgba(0,200,255,0.03)', drawBorder: false },
            ticks: { color: 'rgba(100,150,200,0.2)', font: { size: 9, family: 'monospace' } },
            beginAtZero: true
        },
        y1: { position: 'right', grid: { display: false },
            ticks: { color: 'rgba(100,150,200,0.2)', font: { size: 9, family: 'monospace' } },
            beginAtZero: true
        }
    }
};

function initCharts() {
    if (!chartsAvailable) {
        console.warn('Chart.js is unavailable; charts disabled.');
        return;
    }
    trafficChart = new Chart(document.getElementById('trafficChart'), {
        type: 'line',
        data: { labels, datasets: [
            { label: 'Pkts/s', data: packetRates,
              borderColor: '#00c8ff', backgroundColor: 'rgba(0,200,255,0.04)',
              fill: true, tension: 0.3, pointRadius: 0, borderWidth: 1 },
            { label: 'Bytes/s', data: byteRates,
              borderColor: '#ffaa00', backgroundColor: 'rgba(255,170,0,0.03)',
              fill: true, tension: 0.3, pointRadius: 0, borderWidth: 1, yAxisID: 'y1' }
        ]},
        options: chartOpts
    });

    protocolChart = new Chart(document.getElementById('protocolChart'), {
        type: 'doughnut',
        data: { labels: [], datasets: [{ data: [],
            backgroundColor: ['#00c8ff','#ff66a0','#00ff88','#ffaa00','rgba(100,150,200,0.15)'],
            borderWidth: 0 }] },
        options: {
            responsive: true, maintainAspectRatio: false,
            cutout: '72%',
            plugins: {
                legend: { position: 'bottom',
                    labels: { color: 'rgba(100,150,200,0.4)', padding: 6,
                        font: { size: 9, family: 'monospace' }, boxWidth: 8, boxHeight: 8 }
                }
            }
        }
    });

    topTalkersChart = new Chart(document.getElementById('topTalkersChart'), {
        type: 'bar',
        data: { labels: [], datasets: [{ label: 'Bytes', data: [],
            backgroundColor: 'rgba(0,200,255,0.3)', borderRadius: 2, borderSkipped: false }] },
        options: {
            indexAxis: 'y', responsive: true, maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
                x: { grid: { color: 'rgba(0,200,255,0.03)', drawBorder: false },
                    ticks: { color: 'rgba(100,150,200,0.2)', font: { size: 8, family: 'monospace' } } },
                y: { grid: { display: false },
                    ticks: { color: 'rgba(150,180,210,0.3)', font: { size: 8, family: 'monospace' } } }
            }
        }
    });

    alertTimelineChart = new Chart(document.getElementById('alertTimelineChart'), {
        type: 'bar',
        data: { labels: [], datasets: [
            { label: 'Critical', data: [], backgroundColor: '#ff0044', borderRadius: 1, barPercentage: 0.4 },
            { label: 'High', data: [], backgroundColor: '#ff6600', borderRadius: 1, barPercentage: 0.4 },
            { label: 'Medium', data: [], backgroundColor: '#ffaa00', borderRadius: 1, barPercentage: 0.4 }
        ]},
        options: {
            responsive: true, maintainAspectRatio: false,
            interaction: { intersect: false, mode: 'index' },
            plugins: {
                legend: { position: 'top',
                    labels: { color: 'rgba(100,150,200,0.3)', boxWidth: 8, padding: 6,
                        font: { size: 8, family: 'monospace' } } }
            },
            scales: {
                x: { grid: { display: false },
                    ticks: { color: 'rgba(100,150,200,0.2)', font: { size: 8, family: 'monospace' }, maxTicksLimit: 6 } },
                y: { beginAtZero: true,
                    grid: { color: 'rgba(0,200,255,0.03)', drawBorder: false },
                    ticks: { color: 'rgba(100,150,200,0.2)', font: { size: 8, family: 'monospace' } } }
            }
        }
    });
}

// ============== HELPERS ==============

function esc(t) { const d = document.createElement('div'); d.textContent = t; return d.innerHTML; }
function fmtTime(s) { return new Date(s).toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' }); }
function tLabel() { return new Date().toLocaleTimeString('en-US', { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' }); }
function fmtBytes(b) { if (b < 1024) return b+'B'; if (b < 1048576) return (b/1024).toFixed(1)+'KB'; return (b/1048576).toFixed(1)+'MB'; }
function fmtDur(s) { if (s < 60) return s+'s'; if (s < 3600) return Math.floor(s/60)+'m '+Math.floor(s%60)+'s'; return Math.floor(s/3600)+'h '+Math.floor((s%3600)/60)+'m'; }

function setMonitorUi(isOn, busy) {
    const unit = document.getElementById('monitorUnit');
    const dot = document.getElementById('monitorDot');
    const label = document.getElementById('monitorLabel');
    const btn = document.getElementById('monitorToggle');
    if (!unit || !dot || !label || !btn) return;

    unit.classList.toggle('active', isOn);
    dot.className = 'dot ' + (isOn ? 'green' : 'red');
    label.textContent = isOn ? 'MONITOR ON' : 'MONITOR OFF';
    btn.textContent = isOn ? '[ stop monitor ]' : '[ start monitor ]';
    btn.classList.toggle('active', isOn);
    btn.disabled = !!busy;
}

function loadMonitorStatus() {
    return fetch('/api/monitor/status')
        .then(r => r.json())
        .then(data => setMonitorUi(!!data.monitoring, false))
        .catch(() => setMonitorUi(false, false));
}

function toggleMonitor() {
    const btn = document.getElementById('monitorToggle');
    const isOn = btn && btn.classList.contains('active');
    setMonitorUi(isOn, true);
    fetch('/api/monitor/' + (isOn ? 'stop' : 'start'), { method: 'POST' })
        .then(r => {
            if (!r.ok) {
                return r.json().then(err => { throw new Error(err.error || 'Monitor request failed'); });
            }
            return r.json();
        })
        .then(() => loadMonitorStatus())
        .catch((err) => {
            console.warn('Monitor toggle error:', err);
            setMonitorUi(isOn, false);
            loadMonitorStatus();
        });
}

// ============== TRAFFIC CHART ==============

function addPt(label, pkt, byt) {
    labels.push(label); packetRates.push(pkt); byteRates.push(byt);
    if (labels.length > MAX_POINTS) { labels.shift(); packetRates.shift(); byteRates.shift(); }
    if (trafficChart) trafficChart.update('none');
}

// ============== PROTOCOL ==============

const PCOL = { TCP: '#00c8ff', UDP: '#ff66a0', ICMP: '#00ff88', Other: 'rgba(100,150,200,0.15)' };
function updProto(dist) {
    if (!protocolChart || !dist || Object.keys(dist).length === 0) return;
    protocolChart.data.labels = Object.keys(dist);
    protocolChart.data.datasets[0].data = Object.values(dist);
    protocolChart.data.datasets[0].backgroundColor = Object.keys(dist).map(p => PCOL[p] || 'rgba(100,150,200,0.15)');
    protocolChart.update('none');
}

// ============== TOP TALKERS ==============

function updTalkers(t) {
    if (!topTalkersChart || !t || t.length === 0) return;
    topTalkersChart.data.labels = t.map(x => x.ip);
    topTalkersChart.data.datasets[0].data = t.map(x => x.bytes_sent);
    topTalkersChart.data.datasets[0].backgroundColor = t.map((_, i) =>
        i === 0 ? 'rgba(255,0,68,0.4)' : i < 3 ? 'rgba(255,102,0,0.3)' : 'rgba(0,200,255,0.2)'
    );
    topTalkersChart.update('none');
}

// ============== ALERT TIMELINE ==============

function updTimeline(data) {
    if (!alertTimelineChart || !data || data.length === 0) return;
    const mins = [...new Set(data.map(d => d.minute))].slice(-20);
    const byS = { critical: [], high: [], medium: [] };
    mins.forEach(m => {
        const row = data.filter(d => d.minute === m);
        byS.critical.push((row.find(r => r.severity === 'critical') || {}).count || 0);
        byS.high.push((row.find(r => r.severity === 'high') || {}).count || 0);
        byS.medium.push((row.find(r => r.severity === 'medium') || {}).count || 0);
    });
    alertTimelineChart.data.labels = mins.map(m => m.slice(11));
    alertTimelineChart.data.datasets[0].data = byS.critical;
    alertTimelineChart.data.datasets[1].data = byS.high;
    alertTimelineChart.data.datasets[2].data = byS.medium;
    alertTimelineChart.update('none');
}

function loadTimeline() {
    fetch('/api/alerts/timeline?minutes=30')
        .then(r => r.json())
        .then(data => updTimeline(data));
}

// ============== THREAT GAUGE ==============

function updThreat(n) {
    const fill = document.getElementById('gaugeFill');
    const txt = document.getElementById('gaugeText');
    if (n > 0) {
        const level = n > 5 ? 'critical' : n > 2 ? 'high' : 'medium';
        fill.className = 'gauge-fill ' + level;
        txt.textContent = level.toUpperCase();
        txt.className = 'gauge-text ' + (level === 'critical' ? 'danger' : level === 'high' ? 'warning' : 'caution');
    } else {
        fill.className = 'gauge-fill low';
        txt.textContent = 'SECURE';
        txt.className = 'gauge-text secure';
    }
}

// ============== ALERTS ==============

function addAlert(a) {
    const wrap = document.getElementById('alertsContainer');
    const e = wrap.querySelector('.empty-state');
    if (e) e.remove();

    const el = document.createElement('div');
    el.className = 'alert-item ' +
        (a.severity === 'critical' ? 'crit' : a.severity === 'high' ? 'high' : 'med');
    el.innerHTML =
        '<span class="alert-badge">' + a.severity + '</span>' +
        '<div class="alert-content">' +
            '<div class="alert-source">' + esc(a.type) + '</div>' +
            '<div class="alert-desc">' + esc(a.description) + '</div>' +
            '<div class="alert-meta">' +
                '<span class="ip">' + esc(a.source_ip || '?') + '</span> &middot; ' +
                fmtTime(a.timestamp) +
            '</div>' +
        '</div>';
    wrap.insertBefore(el, wrap.firstChild);
    while (wrap.children.length > 80) wrap.removeChild(wrap.lastChild);
}

function loadAlerts() {
    const type = document.getElementById('filterType').value;
    const sev = document.getElementById('filterSeverity').value;
    const srch = document.getElementById('filterSearch').value;
    let url = '/api/alerts?limit=50';
    if (type || sev || srch)
        url += '&type=' + encodeURIComponent(type) + '&severity=' + encodeURIComponent(sev) + '&search=' + encodeURIComponent(srch);
    fetch(url)
        .then(r => r.json())
        .then(data => {
            const a = data.alerts || data;
            const wrap = document.getElementById('alertsContainer');
            wrap.innerHTML = '';
            if (a.length === 0) {
                wrap.innerHTML = '<div class="empty-state">// awaiting signal</div>';
                return;
            }
            a.reverse().forEach(addAlert);
        });
}

function loadTypes() {
    fetch('/api/alerts/types')
        .then(r => r.json())
        .then(types => {
            const sel = document.getElementById('filterType');
            types.forEach(t => {
                const o = document.createElement('option');
                o.value = t; o.textContent = t;
                sel.appendChild(o);
            });
        });
}

// ============== CONNECTIONS ==============

function updConns(conns) {
    const tb = document.getElementById('connectionsBody');
    document.getElementById('connCount').textContent = (conns ? conns.length : 0) + ' connections';
    if (!conns || conns.length === 0) {
        tb.innerHTML = '<tr><td colspan="10" class="empty-state" style="padding:16px;">no active connections</td></tr>';
        return;
    }
    tb.innerHTML = conns.map(c =>
        '<tr>' +
            '<td class="src-ip">' + esc(c.src_ip) + '</td>' +
            '<td class="dst-ip">' + esc(c.dst_ip) + '</td>' +
            '<td class="port">' + c.dst_port + '</td>' +
            '<td class="proto-' + c.proto.toLowerCase() + '">' + c.proto + '</td>' +
            '<td class="app-proto">' + (c.app_proto || '-') + '</td>' +
            '<td class="bytes">' + fmtBytes(c.bytes) + '</td>' +
            '<td class="packets">' + c.packets + '</td>' +
            '<td class="age">' + fmtDur(c.age_sec) + '</td>' +
            '<td class="geo-' + (c.src_geo || 'unknown').toLowerCase() + '">' + (c.src_geo || '-') + '</td>' +
            '<td class="geo-' + (c.dst_geo || 'unknown').toLowerCase() + '">' + (c.dst_geo || '-') + '</td>' +
        '</tr>'
    ).join('');
}

// ============== BLACKLIST ==============

function loadBlacklist() {
    fetch('/api/blacklist')
        .then(r => r.json())
        .then(items => {
            const tb = document.getElementById('blacklistBody');
            tb.innerHTML = '';
            if (items.length === 0) {
                tb.innerHTML = '<tr><td colspan="3" style="color:rgba(100,150,200,0.15);text-align:center;padding:16px;">// no entries</td></tr>';
                return;
            }
            items.forEach(item => {
                const tr = document.createElement('tr');
                tr.innerHTML = '<td class="ip-col">' + esc(item.ip_address) + '</td>' +
                    '<td class="desc-col">' + esc(item.description || '') + '</td>' +
                    '<td><button class="btn btn-danger" data-id="' + item.id + '">[ remove ]</button></td>';
                tb.appendChild(tr);
            });
            tb.querySelectorAll('.btn-danger').forEach(btn => {
                btn.addEventListener('click', () => {
                    fetch('/api/blacklist/' + btn.dataset.id, { method: 'DELETE' })
                        .then(r => r.json())
                        .then(() => loadBlacklist());
                });
            });
        });
}

// ============== EXPORT ==============

function exportAlerts() {
    const type = document.getElementById('filterType').value;
    const sev = document.getElementById('filterSeverity').value;
    const srch = document.getElementById('filterSearch').value;
    let url = '/api/alerts/export?';
    if (type) url += 'type=' + encodeURIComponent(type) + '&';
    if (sev) url += 'severity=' + encodeURIComponent(sev) + '&';
    if (srch) url += 'search=' + encodeURIComponent(srch) + '&';
    window.open(url, '_blank');
}

// ============== SOCKET ==============

const socket = window.io ? io() : { on: function() {} };
socket.on('connect', () => {
    document.getElementById('liveDot').style.background = '#00ff88';
    document.getElementById('liveDot').style.boxShadow = '0 0 4px #00ff88';
    document.getElementById('liveLabel').textContent = 'LIVE';
    document.getElementById('liveLabel').style.color = 'rgba(0,255,136,0.6)';
});
socket.on('disconnect', () => {
    document.getElementById('liveDot').style.background = '#ff0044';
    document.getElementById('liveDot').style.boxShadow = '0 0 4px #ff0044';
    document.getElementById('liveLabel').textContent = 'DISCONNECTED';
    document.getElementById('liveLabel').style.color = 'rgba(255,0,68,0.6)';
});

function setCaptureUi(status) {
    const dot = document.getElementById('captureDot');
    const label = document.getElementById('captureLabel');
    if (!dot || !label) return;
    if (status && status.capture_ready) {
        dot.className = 'dot green';
        dot.style.boxShadow = '0 0 4px #00ff88';
        label.textContent = 'CAPTURE';
        label.style.color = 'rgba(0,255,136,0.6)';
    } else if (status && status.running) {
        dot.className = 'dot yellow';
        dot.style.boxShadow = '0 0 4px #ffaa00';
        label.textContent = 'NO CAPTURE';
        label.style.color = 'rgba(255,170,0,0.6)';
    } else {
        dot.className = 'dot red';
        dot.style.boxShadow = '0 0 4px #ff0044';
        label.textContent = 'OFFLINE';
        label.style.color = 'rgba(255,0,68,0.6)';
    }
    const errEl = document.getElementById('captureError');
    if (errEl) {
        errEl.textContent = (status && status.last_error) ? '! ' + status.last_error : '';
        errEl.style.display = (status && status.last_error) ? 'block' : 'none';
    }
}

function loadCaptureStatus() {
    return fetch('/api/capture/status')
        .then(r => r.json())
        .then(data => setCaptureUi(data))
        .catch(() => setCaptureUi(null));
}

socket.on('traffic_update', (data) => {
    document.getElementById('totalPackets').textContent = (data.total_packets || 0).toLocaleString();
    document.getElementById('totalAlerts').textContent = data.total_alerts || 0;
    document.getElementById('packetRate').innerHTML = (data.packet_rate || 0) + ' <small>p/s</small>';
    document.getElementById('byteRate').innerHTML = fmtBytes(data.byte_rate || 0) + ' <small>/s</small>';
    updThreat(data.total_alerts || 0);
    addPt(tLabel(), data.packet_rate || 0, data.byte_rate || 0);
    updConns(data.connections);
    updProto(data.protocol_distribution);
    updTalkers(data.top_talkers);
});

socket.on('new_alert', (alert) => {
    addAlert(alert);
    loadTimeline();
});

// ============== EVENTS ==============

document.getElementById('applyFilter').addEventListener('click', loadAlerts);
document.getElementById('filterSearch').addEventListener('keydown', (e) => { if (e.key === 'Enter') loadAlerts(); });
document.getElementById('exportAlerts').addEventListener('click', exportAlerts);
document.getElementById('clearAlerts').addEventListener('click', () => {
    fetch('/api/alerts', { method: 'DELETE' })
        .then(r => r.json())
        .then(() => {
            document.getElementById('alertsContainer').innerHTML = '<div class="empty-state">// awaiting signal</div>';
        });
});

document.getElementById('monitorToggle').addEventListener('click', toggleMonitor);

function loadDeviceSelector() {
    fetch('/api/devices')
        .then(r => r.json())
        .then(devices => {
            const sel = document.getElementById('deviceSelector');
            const currentVal = sel.value;
            sel.innerHTML = '<option value="">-- manual entry --</option>';
            devices
                .sort((a, b) => (b.bytes_sent || 0) - (a.bytes_sent || 0))
                .forEach(d => {
                    const o = document.createElement('option');
                    o.value = d.ip;
                    const bw = fmtBytes(d.bytes_sent || 0);
                    const host = d.hostname || '--';
                    const os = d.os_type || '?';
                    o.textContent = d.ip + '  |  ' + bw + '  |  ' + host + '  |  ' + os;
                    sel.appendChild(o);
                });
            sel.value = currentVal;
        });
}

const modal = document.getElementById('blacklistModal');
document.getElementById('addBlacklistBtn').addEventListener('click', () => {
    loadDeviceSelector();
    modal.classList.add('active');
});
document.getElementById('modalCancel').addEventListener('click', () => modal.classList.remove('active'));
modal.addEventListener('click', (e) => { if (e.target === modal) modal.classList.remove('active'); });
document.getElementById('deviceSelector').addEventListener('change', function() {
    if (this.value) {
        document.getElementById('ipInput').value = this.value;
    }
});
document.getElementById('blacklistForm').addEventListener('submit', (e) => {
    e.preventDefault();
    const ip = document.getElementById('ipInput').value.trim();
    const desc = document.getElementById('descInput').value.trim();
    if (!ip) return;
    fetch('/api/blacklist', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip, description: desc }),
    }).then(r => {
        if (r.ok) {
            modal.classList.remove('active');
            document.getElementById('ipInput').value = '';
            document.getElementById('descInput').value = '';
            loadBlacklist();
        } else {
            alert('IP already registered');
        }
    });
});

// ============== INIT ==============

initBg();
initCharts();
loadAlerts();
loadTypes();
loadBlacklist();
loadTimeline();
loadMonitorStatus();
loadCaptureStatus();
setInterval(loadBlacklist, 30000);
setInterval(loadTimeline, 15000);
setInterval(loadMonitorStatus, 10000);
setInterval(loadCaptureStatus, 10000);
