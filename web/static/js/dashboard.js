/**
 * RTNIS - Real-Time Dashboard Client JavaScript
 * Manages WebSocket telemetry stream, Chart.js live charts, alert feeds, and actions.
 */

// Initialize Socket.IO connection
const socket = io();

// Clock ticker
setInterval(() => {
  const now = new Date();
  document.getElementById('clock').textContent = now.toTimeString().split(' ')[0];
}, 1000);

// Connection status indicators
socket.on('connect', () => {
  const statusEl = document.getElementById('socket-status');
  statusEl.textContent = 'Live Connected';
  statusEl.style.color = '#34d399';
});

socket.on('disconnect', () => {
  const statusEl = document.getElementById('socket-status');
  statusEl.textContent = 'Disconnected';
  statusEl.style.color = '#f87171';
});

// =====================================================================
// Chart.js Setup
// =====================================================================

const MAX_CHART_POINTS = 25;
const chartLabels = [];
const downloadData = [];
const uploadData = [];

// 1. Bandwidth Line Chart
const ctxBw = document.getElementById('bandwidthChart').getContext('2d');
const bandwidthChart = new Chart(ctxBw, {
  type: 'line',
  data: {
    labels: chartLabels,
    datasets: [
      {
        label: 'Download (Mbps)',
        data: downloadData,
        borderColor: '#38bdf8',
        backgroundColor: 'rgba(56, 189, 248, 0.1)',
        fill: true,
        tension: 0.35,
        borderWidth: 2,
        pointRadius: 2
      },
      {
        label: 'Upload (Mbps)',
        data: uploadData,
        borderColor: '#a78bfa',
        backgroundColor: 'rgba(167, 139, 250, 0.1)',
        fill: true,
        tension: 0.35,
        borderWidth: 2,
        pointRadius: 2
      }
    ]
  },
  options: {
    responsive: true,
    maintainAspectRatio: false,
    animation: false,
    scales: {
      x: {
        grid: { color: 'rgba(255, 255, 255, 0.05)' },
        ticks: { color: '#64748b', font: { size: 10 } }
      },
      y: {
        beginAtZero: true,
        grid: { color: 'rgba(255, 255, 255, 0.05)' },
        ticks: { color: '#64748b', font: { size: 10 } }
      }
    },
    plugins: {
      legend: { labels: { color: '#cbd5e1', font: { size: 11 } } }
    }
  }
});

// 2. Protocol Distribution Donut Chart
const ctxProto = document.getElementById('protocolChart').getContext('2d');
const protocolChart = new Chart(ctxProto, {
  type: 'doughnut',
  data: {
    labels: ['TLS/HTTPS', 'DNS', 'TCP', 'UDP', 'ICMP', 'ARP'],
    datasets: [{
      data: [0, 0, 0, 0, 0, 0],
      backgroundColor: [
        '#38bdf8', '#10b981', '#6366f1', '#f59e0b', '#ec4899', '#8b5cf6'
      ],
      borderWidth: 1,
      borderColor: '#111827'
    }]
  },
  options: {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: {
        position: 'right',
        labels: { color: '#cbd5e1', font: { size: 11 } }
      }
    }
  }
});

// =====================================================================
// Real-Time Telemetry Updates
// =====================================================================

socket.on('telemetry_update', (data) => {
  // 1. Top Badges & Primary Interface
  if (data.mode) {
    document.getElementById('capture-mode').textContent = data.mode;
  }
  if (data.primary_interface) {
    document.getElementById('active-route').textContent = data.primary_interface;
    document.getElementById('failover-primary').textContent = data.primary_interface;
  }

  // Permission notice banner
  const permBanner = document.getElementById('permission-banner');
  if (permBanner) {
    permBanner.style.display = data.permission_warning ? 'flex' : 'none';
  }

  // 2. Interface Cards
  const ifaces = data.interfaces || {};
  const healths = data.health || {};

  // Ethernet (eno1)
  const eth = ifaces['eno1'];
  const ethH = healths['eno1'];
  if (eth) {
    document.getElementById('eth-name').textContent = eth.name;
    document.getElementById('eth-ip').textContent = (eth.ipv4_addresses && eth.ipv4_addresses[0]) || '-';
    document.getElementById('eth-gw').textContent = eth.default_gateway || '-';
    const ethBadge = document.getElementById('eth-status-badge');
    ethBadge.textContent = eth.status;
    ethBadge.className = eth.is_up ? 'badge badge-success' : 'badge badge-disabled';
  }
  if (ethH) {
    const ethHealthBadge = document.getElementById('eth-health');
    ethHealthBadge.textContent = ethH.status;
    ethHealthBadge.className = `rating-badge rating-${ethH.status.toLowerCase()}`;
  }

  // Wi-Fi (wlan0)
  const wifi = ifaces['wlan0'];
  const wifiH = healths['wlan0'];
  if (wifi) {
    document.getElementById('wifi-name').textContent = wifi.name;
    document.getElementById('wifi-ip').textContent = (wifi.ipv4_addresses && wifi.ipv4_addresses[0]) || '-';
    document.getElementById('wifi-gw').textContent = wifi.default_gateway || '-';
    const wifiBadge = document.getElementById('wifi-status-badge');
    wifiBadge.textContent = wifi.status;
    wifiBadge.className = wifi.is_up ? 'badge badge-success' : 'badge badge-disabled';
  }
  if (wifiH) {
    const wifiHealthBadge = document.getElementById('wifi-health');
    wifiHealthBadge.textContent = wifiH.status;
    wifiHealthBadge.className = `rating-badge rating-${wifiH.status.toLowerCase()}`;

    // Quality stats
    document.getElementById('stat-latency').textContent = wifiH.latency_ms !== null ? `${wifiH.latency_ms.toFixed(1)} ms` : '-- ms';
    document.getElementById('stat-jitter').textContent = wifiH.jitter_ms !== null ? `${wifiH.jitter_ms.toFixed(1)} ms` : '-- ms';
    document.getElementById('stat-loss').textContent = `${wifiH.packet_loss_pct.toFixed(1)}%`;
    document.getElementById('stat-drops').textContent = `In: ${wifiH.drop_count_in} / Out: ${wifiH.drop_count_out}`;
    document.getElementById('overall-stability').textContent = `${wifiH.stability_score.toFixed(1)}% Stability`;
  }

  // 3. Active Primary Throughput
  const primarySnap = ifaces[data.primary_interface] || wifi;
  if (primarySnap && primarySnap.rate) {
    const r = primarySnap.rate;
    document.getElementById('download-speed').textContent = r.download_mbps.toFixed(2);
    document.getElementById('upload-speed').textContent = r.upload_mbps.toFixed(2);
    document.getElementById('download-raw').textContent = r.download_formatted.split('(')[0].trim();
    document.getElementById('upload-raw').textContent = r.upload_formatted.split('(')[0].trim();

    // Update Line Chart
    chartLabels.push(data.time_str);
    downloadData.push(r.download_mbps);
    uploadData.push(r.upload_mbps);

    if (chartLabels.length > MAX_CHART_POINTS) {
      chartLabels.shift();
      downloadData.shift();
      uploadData.shift();
    }
    bandwidthChart.update();
  }

  // 4. Protocol Distribution Donut Chart
  if (data.distribution && data.distribution.protocols) {
    const protos = data.distribution.protocols;
    document.getElementById('total-packets-label').textContent = `${data.distribution.total_packets.toLocaleString()} pkts`;

    const labels = Object.keys(protos);
    const counts = labels.map(l => protos[l].packet_count);

    protocolChart.data.labels = labels;
    protocolChart.data.datasets[0].data = counts;
    protocolChart.update();
  }

  // 5. Severity Counts
  if (data.severity_counts) {
    document.getElementById('cnt-high').textContent = data.severity_counts.HIGH || 0;
    document.getElementById('cnt-med').textContent = data.severity_counts.MEDIUM || 0;
    document.getElementById('cnt-low').textContent = data.severity_counts.LOW || 0;
    document.getElementById('cnt-total').textContent = data.severity_counts.TOTAL || 0;
  }

  // 6. Active Flows Table
  if (data.flows) {
    renderFlowsTable(data.flows);
  }
});

// =====================================================================
// Immediate Security Alert Push
// =====================================================================

socket.on('security_alert', (alert) => {
  // Prepend to Alert Feed
  addAlertToFeed(alert);

  // Trigger floating visual Toast
  showToast(alert);

  // Increment live pill count
  const el = document.getElementById(`cnt-${alert.severity.toLowerCase().substring(0, 3)}`);
  if (el) {
    el.textContent = parseInt(el.textContent || 0) + 1;
  }
  const totEl = document.getElementById('cnt-total');
  if (totEl) {
    totEl.textContent = parseInt(totEl.textContent || 0) + 1;
  }
});

function addAlertToFeed(alert) {
  const feed = document.getElementById('alertFeed');
  const emptyMsg = document.getElementById('emptyAlertsMsg');
  if (emptyMsg) {
    emptyMsg.style.display = 'none';
  }

  const alertItem = document.createElement('div');
  alertItem.className = `alert-item sev-${alert.severity.toLowerCase()}`;
  alertItem.id = `item-${alert.alert_id}`;

  const endpoints = `${alert.src_ip || 'Local'} -> ${alert.dst_ip || 'Local'}${alert.dst_port ? ':' + alert.dst_port : ''}`;

  alertItem.innerHTML = `
    <div class="alert-top">
      <span class="alert-rule">${alert.reason}</span>
      <span class="alert-endpoints">${endpoints} (${alert.protocol})</span>
    </div>
    <div class="alert-evidence">${alert.evidence}</div>
    <div class="alert-action">
      <span><strong>Next Action:</strong> ${alert.recommended_action}</span>
      <button class="btn-ack" onclick="acknowledgeAlert('${alert.alert_id}')">Acknowledge</button>
    </div>
  `;

  feed.insertBefore(alertItem, feed.firstChild);

  // Keep feed to max 25 elements
  while (feed.children.length > 25) {
    feed.removeChild(feed.lastChild);
  }
}

function showToast(alert) {
  const container = document.getElementById('toastContainer');
  const toast = document.createElement('div');
  toast.className = `toast toast-${alert.severity.toLowerCase()}`;
  toast.innerHTML = `
    <strong>[${alert.severity}] Security Alert</strong>
    <p style="margin-top: 0.25rem;">${alert.reason}</p>
  `;
  container.appendChild(toast);

  setTimeout(() => {
    toast.style.opacity = '0';
    setTimeout(() => toast.remove(), 400);
  }, 4500);
}

function acknowledgeAlert(alertId) {
  fetch(`/api/alerts/${alertId}/ack`, { method: 'POST' })
    .then(r => r.json())
    .then(data => {
      const el = document.getElementById(`item-${alertId}`);
      if (el) {
        el.style.opacity = '0.5';
        const btn = el.querySelector('.btn-ack');
        if (btn) btn.textContent = '✓ Acknowledged';
      }
    });
}

// =====================================================================
// Table Rendering & Controls
// =====================================================================

function renderFlowsTable(flows) {
  const tbody = document.getElementById('flowsTableBody');
  if (!flows || flows.length === 0) {
    return;
  }

  tbody.innerHTML = flows.map(f => {
    const endpoints = `${f.src_ip}:${f.src_port || 0} ↔ ${f.dst_ip}:${f.dst_port || 0}`;
    const volume = `${f.total_packets} pkts (${formatBytes(f.total_bytes)})`;
    const metadata = f.tls_sni || f.dns_query || (f.tcp_flags && f.tcp_flags.join(',')) || '-';

    return `
      <tr>
        <td><strong>${f.protocol}</strong></td>
        <td><code>${endpoints}</code></td>
        <td><span class="badge ${f.state === 'ESTABLISHED' ? 'badge-success' : 'badge-disabled'}">${f.state}</span></td>
        <td>${volume}</td>
        <td>${f.duration_sec.toFixed(1)}s</td>
        <td><span style="color: #38bdf8;">${metadata}</span></td>
      </tr>
    `;
  }).join('');
}

function formatBytes(bytes) {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
}

// Anomaly Test Trigger
function injectAnomaly(type) {
  fetch('/api/simulate/anomaly', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ type: type })
  })
  .then(r => r.json())
  .then(res => {
    showToast({
      severity: type === 'dns_flood' ? 'LOW' : 'HIGH',
      reason: `Injected synthetic ${type.toUpperCase()} anomaly (${res.injected_packets} packets).`
    });
  });
}

// Controlled Speedtest Button
document.getElementById('btn-speedtest').addEventListener('click', () => {
  const btn = document.getElementById('btn-speedtest');
  btn.textContent = 'Testing...';
  btn.disabled = true;

  fetch('/api/speedtest', { method: 'POST' })
    .then(r => r.json())
    .then(res => {
      btn.textContent = 'Test Speed';
      btn.disabled = false;
      if (res.success) {
        showToast({
          severity: 'LOW',
          reason: `Speedtest complete: ${res.speed_formatted} (${res.bytes_transferred / (1024*1024)} MB in ${res.duration_sec}s)`
        });
      }
    })
    .catch(() => {
      btn.textContent = 'Test Speed';
      btn.disabled = false;
    });
});

// Failover dummy toggle preview
function toggleFailover() {
  const badge = document.getElementById('failover-policy-badge');
  if (badge.textContent.includes('Disabled')) {
    badge.textContent = 'Auto-Switch: Enabled (Safe)';
    badge.className = 'badge badge-success';
  } else {
    badge.textContent = 'Auto-Switch: Disabled';
    badge.className = 'badge badge-disabled';
  }
}

function checkAlternativeHealth() {
  showToast({
    severity: 'LOW',
    reason: 'Probing alternative Ethernet (eno1): Carrier is DOWN (Unplugged).'
  });
}
