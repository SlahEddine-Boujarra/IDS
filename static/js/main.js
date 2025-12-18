function startScan() {
    const ip = document.getElementById("ipInput").value.trim();
    const resultsDiv = document.getElementById("results");
    const btn = document.querySelector("button[onclick='startScan()']");

    if (!ip) { resultsDiv.innerHTML = '<div class="alert alert-danger">⚠️ Enter a valid IP.</div>'; return; }

    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm me-2" role="status"></span> Scanning...';
    resultsDiv.innerHTML = '<div class="text-center my-3"><div class="spinner-border text-primary" role="status"></div> <strong>Scanning ports 1–1000...</strong></div>';

    fetch("/scan", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ip_range: ip }) })
    .then(res => res.json())
    .then(data => {
        btn.disabled = false;
        btn.innerHTML = 'Start Scan';
        if (data.error) {
            resultsDiv.innerHTML = `<div class="alert alert-danger">❌ ${data.error}</div>`;
        } else {
            const portsList = data.open_ports.length > 0 
                ? data.open_ports.map(p => `<li class="list-group-item">Port <strong>${p}</strong> <span class="badge float-end bg-success">Open</span></li>`).join('')
                : '<li class="list-group-item text-center text-muted">No open ports</li>';
            resultsDiv.innerHTML = `<div class="card border-success"><div class="card-body"><h5 class="card-title text-center text-white">✅ Scan Complete</h5><p class="text-center text-white">Target: <strong>${data.ip}</strong></p><ul class="list-group">${portsList}</ul></div></div>`;
        }
        fetchLogs();
    }).catch(() => { btn.disabled = false; btn.innerHTML = 'Start Scan'; resultsDiv.innerHTML = '<div class="alert alert-danger">🚨 Server error.</div>'; });
}

function fetchLogs() {
    fetch('/logs').then(res => res.json()).then(data => {
        const logEl = document.getElementById('logOutput');
        const lines = (data.logs || '').split('\n').filter(l => l.trim() !== '');
        logEl.textContent = lines.slice(-10).join('\n');
        logEl.scrollTop = logEl.scrollHeight;
    });
}

function fetchIDSAlerts() {
    fetch('/ids_alerts').then(res => res.json()).then(data => {
        const alertEl = document.getElementById('idsAlertOutput');
        const lines = (data.alerts || '').split('\n').filter(l => l.trim() !== '');
        alertEl.textContent = lines.slice(-10).join('\n');
        alertEl.scrollTop = alertEl.scrollHeight;
    });
}

fetchLogs();
fetchIDSAlerts();
setInterval(fetchLogs, 5000);
setInterval(fetchIDSAlerts, 5000);
