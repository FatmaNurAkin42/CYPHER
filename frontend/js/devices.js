function esc(t) { const d = document.createElement('div'); d.textContent = t; return d.innerHTML; }
function fBytes(b) { if (b < 1024) return b+'B'; if (b < 1048576) return (b/1024).toFixed(1)+'KB'; return (b/1048576).toFixed(1)+'MB'; }
function fDur(s) { if (s < 60) return s+'s'; if (s < 3600) return Math.floor(s/60)+'m '+Math.floor(s%60)+'s'; return Math.floor(s/3600)+'h '+Math.floor((s%3600)/60)+'m'; }
function fBytesShort(b) { if (b < 1024) return b+'B'; if (b < 1048576) return (b/1024).toFixed(1)+'K'; return (b/1048576).toFixed(1)+'M'; }

function loadDevices() {
    fetch('/api/devices')
        .then(r => r.json())
        .then(devices => {
            document.getElementById('deviceCount').textContent = devices.length + ' devices';
            const tb = document.getElementById('devicesBody');
            if (devices.length === 0) {
                tb.innerHTML = '<tr><td colspan="11" style="color:rgba(100,150,200,0.15);text-align:center;padding:40px;">// no devices detected</td></tr>';
                return;
            }
            tb.innerHTML = devices.map(d => {
                const sClass = d.active ? 'active' : 'idle';
                const sLabel = d.active ? 'ACTIVE' : 'IDLE';
                const bClass = d.blocked ? 'active' : '';
                const bLabel = d.blocked ? 'UNBLOCK' : 'BLOCK';
                const bAct = d.blocked ? 'unblock' : 'block';
                const bBadge = d.blocked && d.block_status
                    ? ' <span class="block-badge ' + d.block_status + '">'
                        + (d.block_status === 'blocked' ? '\u2713'
                            : d.block_status === 'partial' ? '!\uFE0F'
                            : '\u23F3') + '</span>'
                    : '';
                const osD = d.os_type
                    ? '<span style="color:#00c8ff">' + esc(d.os_type) + '</span>'
                    : '<span style="color:rgba(100,150,200,0.2)">detecting...</span>';
                let tIcon = '\u25CF'; let tCol = 'rgba(100,150,200,0.3)';
                if (d.device_type === 'Mobile') { tIcon = '\u260E'; tCol = '#ff66a0'; }
                else if (d.device_type === 'PC') { tIcon = '\u2395'; tCol = '#00c8ff'; }
                else if (d.device_type === 'Network') { tIcon = '\u25A3'; tCol = '#00ff88'; }
                else if (d.device_type === 'Server/Linux') { tIcon = '\u2699'; tCol = '#ffaa00'; }
                const tDisp = d.device_type
                    ? '<span style="color:' + tCol + '">' + tIcon + ' ' + esc(d.device_type) + '</span>'
                    : '<span style="color:rgba(100,150,200,0.2)">' + tIcon + ' unknown</span>';
                return '<tr>' +
                    '<td class="src-ip">' + esc(d.ip) + '</td>' +
                    '<td class="device-mac">' + (d.mac || '<span style="color:rgba(255,0,68,0.4);">pending</span>') + '</td>' +
                    '<td class="device-hostname">' + esc(d.hostname || '--') + '</td>' +
                    '<td>' + osD + '</td>' +
                    '<td>' + tDisp + '</td>' +
                    '<td style="color:' + (d.vendor ? 'rgba(150,180,210,0.5)' : 'rgba(100,150,200,0.12)') + '">' + esc(d.vendor || '--') + '</td>' +
                    '<td><span class="device-status ' + sClass + '"></span>' + sLabel + '</td>' +
                    '<td class="bytes">' + fBytesShort(d.bytes_sent) + '</td>' +
                    '<td class="packets">' + d.packets_sent + '</td>' +
                    '<td class="age">' + fDur(d.last_seen) + '</td>' +
                    '<td style="display:flex;gap:3px;">' +
                        '<button class="btn btn-primary" onclick="showDetail(\'' + d.ip + '\')">[ .. ]</button>' +
                        '<button class="btn btn-danger ' + bClass + '" onclick="toggleBlock(\'' + d.ip + '\',\'' + bAct + '\')">[ ' + bLabel + ' ]' + bBadge + '</button>' +
                    '</td>' +
                '</tr>';
            }).join('');
        });
}

function showDetail(ip) {
    fetch('/api/devices/' + encodeURIComponent(ip) + '/connections')
        .then(r => r.json())
        .then(connections => {
            document.getElementById('detailTitle').textContent = '> device detail // ' + ip;
            const tb = connections.reduce((s, c) => s + c.bytes, 0);
            const tp = connections.reduce((s, c) => s + c.packets, 0);
            document.getElementById('detailStats').innerHTML =
                '<div class="mini-card"><div class="val">' + connections.length + '</div><div class="lbl">connections</div></div>' +
                '<div class="mini-card"><div class="val">' + fBytes(tb) + '</div><div class="lbl">total bytes</div></div>' +
                '<div class="mini-card"><div class="val">' + tp + '</div><div class="lbl">total packets</div></div>';

            const tb2 = document.getElementById('detailConnections');
            if (connections.length === 0) {
                tb2.innerHTML = '<tr><td colspan="7" style="color:rgba(100,150,200,0.15);text-align:center;padding:16px;">no connections</td></tr>';
            } else {
                tb2.innerHTML = connections.map(c => {
                    const target = c.direction === 'out' ? c.dst_ip : c.src_ip;
                    return '<tr>' +
                        '<td style="color:rgba(100,150,200,0.35)">' + (c.direction === 'out' ? 'OUT' : 'IN') + '</td>' +
                        '<td class="' + (c.direction === 'out' ? 'dst-ip' : 'src-ip') + '">' + esc(target) + '</td>' +
                        '<td class="port">' + c.dst_port + '</td>' +
                        '<td class="proto-' + c.proto.toLowerCase() + '">' + c.proto + '</td>' +
                        '<td class="app-proto">' + (c.app_proto || '-') + '</td>' +
                        '<td class="bytes">' + fBytes(c.bytes) + '</td>' +
                        '<td class="age">' + fDur(c.age_sec) + '</td>' +
                    '</tr>';
                }).join('');
            }
            document.getElementById('detailModal').classList.add('active');
        });
}

function toggleBlock(ip, action) {
    fetch('/api/devices/' + encodeURIComponent(ip) + '/' + action, { method: 'POST' })
        .then(r => r.json())
        .then(() => loadDevices());
}

document.getElementById('detailModal').addEventListener('click', function(e) {
    if (e.target === this) this.classList.remove('active');
});

// Background canvas
(function() {
    const c = document.getElementById('bgCanvas');
    if (!c) return;
    const ctx = c.getContext('2d');
    let w, h;
    function resize() { w = c.width = window.innerWidth; h = c.height = window.innerHeight; }
    resize(); window.addEventListener('resize', resize);
    const pts = [];
    for (let i = 0; i < 60; i++) pts.push({ x: Math.random() * w, y: Math.random() * h, vx: (Math.random()-0.5)*0.3, vy: (Math.random()-0.5)*0.3 });
    function draw() {
        ctx.clearRect(0, 0, w, h);
        ctx.strokeStyle = 'rgba(0,200,255,0.012)';
        ctx.lineWidth = 0.5;
        for (let i = 0; i < pts.length; i++) {
            for (let j = i+1; j < pts.length; j++) {
                const dx = pts[i].x - pts[j].x, dy = pts[i].y - pts[j].y;
                if (dx*dx + dy*dy < 25000) {
                    ctx.beginPath(); ctx.moveTo(pts[i].x, pts[i].y); ctx.lineTo(pts[j].x, pts[j].y); ctx.stroke();
                }
            }
            pts[i].x += pts[i].vx; pts[i].y += pts[i].vy;
            if (pts[i].x < 0 || pts[i].x > w) pts[i].vx *= -1;
            if (pts[i].y < 0 || pts[i].y > h) pts[i].vy *= -1;
            ctx.fillStyle = 'rgba(0,200,255,0.1)';
            ctx.beginPath(); ctx.arc(pts[i].x, pts[i].y, 1, 0, Math.PI*2); ctx.fill();
        }
        requestAnimationFrame(draw);
    }
    draw();
})();

loadDevices();
setInterval(loadDevices, 3000);
