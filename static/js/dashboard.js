/* ============================================================
   Secure Laptop Health Score System — Dashboard JS
   ============================================================ */

'use strict';

let trendChart = null;
let factorChart = null;
let currentScanId = null;
let tableMode = 'processes';
let lastScanData = null;

const API = '';

/* ── Boot ── */
document.addEventListener('DOMContentLoaded', () => {
  startClock();
  initCharts();
  loadHistory();
  loadStats();
  loadMLInfo();
  checkSystemInfo();
});

/* ── Clock ── */
function startClock() {
  const el = document.getElementById('clockDisplay');
  const tick = () => {
    const now = new Date();
    el.textContent = now.toLocaleTimeString('en-GB', { hour12: false }) + ' UTC' + (now.getTimezoneOffset() === 0 ? '' : (now.getTimezoneOffset() < 0 ? '+' : '-') + Math.abs(now.getTimezoneOffset() / 60));
  };
  tick();
  setInterval(tick, 1000);
}

/* ── System info ── */
async function checkSystemInfo() {
  try {
    const r = await fetch(`${API}/api/health`);
    if (r.ok) {
      document.getElementById('systemInfo').textContent = 'System online';
    }
  } catch {}
}

/* ── Gauge canvas ── */
function drawGauge(score, color) {
  const canvas = document.getElementById('gaugeCanvas');
  const ctx = canvas.getContext('2d');
  const cx = canvas.width / 2, cy = canvas.height / 2;
  const radius = 80;
  const start = Math.PI * 0.75;
  const end = Math.PI * 2.25;
  const filled = start + (score / 100) * (end - start);

  ctx.clearRect(0, 0, canvas.width, canvas.height);

  // Track
  ctx.beginPath();
  ctx.arc(cx, cy, radius, start, end);
  ctx.strokeStyle = '#30363d';
  ctx.lineWidth = 14;
  ctx.lineCap = 'round';
  ctx.stroke();

  // Glow
  ctx.shadowColor = color;
  ctx.shadowBlur = 16;

  // Fill
  const grad = ctx.createLinearGradient(cx - radius, cy, cx + radius, cy);
  grad.addColorStop(0, '#00bfff');
  grad.addColorStop(1, color);
  ctx.beginPath();
  ctx.arc(cx, cy, radius, start, filled);
  ctx.strokeStyle = grad;
  ctx.lineWidth = 14;
  ctx.lineCap = 'round';
  ctx.stroke();
  ctx.shadowBlur = 0;

  // Tick marks
  for (let i = 0; i <= 10; i++) {
    const angle = start + (i / 10) * (end - start);
    const x1 = cx + (radius - 18) * Math.cos(angle);
    const y1 = cy + (radius - 18) * Math.sin(angle);
    const x2 = cx + (radius - 22) * Math.cos(angle);
    const y2 = cy + (radius - 22) * Math.sin(angle);
    ctx.beginPath();
    ctx.moveTo(x1, y1);
    ctx.lineTo(x2, y2);
    ctx.strokeStyle = '#30363d';
    ctx.lineWidth = 2;
    ctx.stroke();
  }
}

/* ── Scan ── */
async function runScan() {
  const btn = document.getElementById('scanBtn');
  const prog = document.getElementById('scanProgress');
  btn.disabled = true;
  btn.classList.add('scanning');
  prog.classList.remove('d-none');

  showToast('🔍 Security scan started…', 'info');

  try {
    const r = await fetch(`${API}/api/scan`, { method: 'POST' });
    const data = await r.json();

    if (!r.ok || data.error) {
      showToast('❌ Scan failed: ' + (data.error || 'Unknown error'), 'danger');
      return;
    }

    currentScanId = data.scan_id;
    lastScanData = data;

    updateScoreDisplay(data);
    updateControls(data);
    updateMLPanel(data.ml_result, data.anomaly);
    updateRecommendations(data.recommendations);
    updateFactorChart(data.factor_breakdown);
    renderTable(data.system);
    loadHistory();
    loadStats();

    document.getElementById('reportBtn').disabled = false;
    showToast(`✅ Scan complete — Score: ${data.score}/100 (${data.risk_category})`, 'success');
  } catch (e) {
    showToast('❌ Network error: ' + e.message, 'danger');
  } finally {
    btn.disabled = false;
    btn.classList.remove('scanning');
    prog.classList.add('d-none');
  }
}

/* ── Score display ── */
function updateScoreDisplay(data) {
  const score = data.score;
  const color = data.risk_color || '#00ff88';

  document.getElementById('scoreValue').textContent = score;
  document.getElementById('scoreValue').style.color = color;
  document.getElementById('scoreValue').style.textShadow = `0 0 20px ${color}80`;
  drawGauge(score, color);

  const badge = document.getElementById('riskBadge');
  badge.textContent = data.risk_category;
  badge.className = 'risk-badge mt-3 risk-' + data.risk_category.toLowerCase();

  const ts = new Date(data.system?.timestamp || Date.now());
  document.getElementById('lastScanTime').textContent = 'Last scan: ' + ts.toLocaleString();

  // Update trend chart
  if (trendChart) {
    const label = ts.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
    trendChart.data.labels.push(label);
    trendChart.data.datasets[0].data.push(score);
    if (trendChart.data.labels.length > 20) {
      trendChart.data.labels.shift();
      trendChart.data.datasets[0].data.shift();
    }
    trendChart.update();
  }
}

/* ── Controls ── */
function updateControls(data) {
  const sys = data.system || {};

  setCtrl('ctrl-firewall',
    sys.firewall?.active,
    sys.firewall?.active ? 'Active' : 'Disabled');

  setCtrl('ctrl-antivirus',
    sys.antivirus?.active,
    sys.antivirus?.active
      ? (sys.antivirus.programs_found?.join(', ').substring(0, 20) || 'Active')
      : 'Not detected');

  const susProc = sys.processes?.suspicious_count || 0;
  setCtrl('ctrl-processes',
    susProc === 0,
    `${sys.processes?.total_count || 0} procs / ${susProc} sus`,
    susProc > 0);

  const susPorts = sys.ports?.suspicious_count || 0;
  setCtrl('ctrl-ports',
    susPorts === 0 && (sys.ports?.open_count || 0) < 20,
    `${sys.ports?.open_count || 0} open / ${susPorts} sus`,
    susPorts > 0);

  const susConn = sys.network?.suspicious_count || 0;
  setCtrl('ctrl-network',
    susConn === 0,
    `${sys.network?.total || 0} conns / ${sys.network?.external_count || 0} ext`,
    susConn > 0);

  setCtrl('ctrl-usb',
    (sys.usb?.count || 0) < 3,
    `${sys.usb?.count || 0} device(s)`,
    (sys.usb?.count || 0) > 4);

  const upd = sys.updates?.pending_count || 0;
  setCtrl('ctrl-updates',
    !sys.updates?.updates_available,
    sys.updates?.updates_available ? `${upd} updates pending` : 'Up to date',
    upd > 10);

  setCtrl('ctrl-ml',
    data.ml_result?.available,
    data.ml_result?.available
      ? `RF+XGB — ${data.ml_result?.model_accuracy}% acc`
      : 'Not available');
}

function setCtrl(id, ok, statusText, warn = false) {
  const el = document.getElementById(id);
  if (!el) return;
  el.classList.remove('ctrl-ok', 'ctrl-warn', 'ctrl-fail');
  if (ok === undefined || ok === null) {
    el.querySelector('.ctrl-status').textContent = statusText || '—';
    return;
  }
  if (ok) {
    el.classList.add(warn ? 'ctrl-warn' : 'ctrl-ok');
  } else {
    el.classList.add('ctrl-fail');
  }
  el.querySelector('.ctrl-status').textContent = statusText;
}

/* ── ML Panel ── */
function updateMLPanel(ml, anomaly) {
  const panel = document.getElementById('mlPanel');
  if (!ml || !ml.available) {
    panel.innerHTML = `<div class="mono small text-center" style="color:var(--warn);padding:20px;">
      <i class="fa-solid fa-triangle-exclamation fa-2x mb-2"></i><br>
      ML libraries not installed.<br>Run: <code>pip install scikit-learn xgboost</code>
    </div>`;
    return;
  }

  const probHtml = Object.entries(ml.label_probabilities || {})
    .sort((a, b) => b[1] - a[1])
    .map(([label, pct]) => {
      const color = riskColor(label);
      return `<div class="d-flex justify-content-between align-items-center mb-1">
        <span class="mono" style="font-size:0.65rem;color:${color}">${label}</span>
        <div class="flex-fill mx-2" style="height:4px;background:var(--border);border-radius:2px;">
          <div style="height:100%;width:${pct}%;background:${color};border-radius:2px;transition:width 1s"></div>
        </div>
        <span class="mono" style="font-size:0.65rem;color:var(--muted)">${pct}%</span>
      </div>`;
    }).join('');

  const anomalyColor = (anomaly?.anomaly_score || 0) > 60 ? 'var(--danger)' : 'var(--accent)';
  const anomalyWidth = anomaly?.anomaly_score || 0;

  panel.innerHTML = `
    <div class="ml-stat"><span class="ml-stat-label">Predicted Risk</span><span class="ml-stat-val" style="color:${riskColor(ml.predicted_label)}">${ml.predicted_label}</span></div>
    <div class="ml-stat"><span class="ml-stat-label">ML Score Estimate</span><span class="ml-stat-val">${ml.predicted_score}/100</span></div>
    <div class="ml-stat"><span class="ml-stat-label">Confidence</span><span class="ml-stat-val">${ml.confidence}%</span></div>
    <div class="ml-confidence-bar"><div class="ml-confidence-fill" style="width:${ml.confidence}%"></div></div>
    <div class="ml-stat mt-2"><span class="ml-stat-label">Model Accuracy</span><span class="ml-stat-val">${ml.model_accuracy}%</span></div>
    <div class="ml-stat"><span class="ml-stat-label">Model MAE</span><span class="ml-stat-val">±${ml.model_mae} pts</span></div>
    <div class="mt-2 mb-1" style="font-size:0.65rem;color:var(--muted);font-family:var(--font-mono)">Risk Probabilities</div>
    ${probHtml}
    <div class="anomaly-bar-wrap">
      <div class="d-flex justify-content-between">
        <span class="mono" style="font-size:0.65rem;color:var(--muted)">ANOMALY SCORE</span>
        <span class="mono" style="font-size:0.65rem;color:${anomalyColor}">${anomaly?.anomaly_score || 0}%</span>
      </div>
      <div class="anomaly-bar"><div class="anomaly-fill" style="width:${anomalyWidth}%;background:${anomalyColor}"></div></div>
      <div style="font-size:0.62rem;color:var(--muted);margin-top:3px">${anomaly?.description || ''}</div>
    </div>
  `;
}

function riskColor(label) {
  const map = { Low: '#00ff88', Medium: '#ffcc00', High: '#ff6600', Critical: '#ff0040' };
  return map[label] || '#8b949e';
}

/* ── Recommendations ── */
function updateRecommendations(recs) {
  const el = document.getElementById('recList');
  if (!recs || recs.length === 0) {
    el.innerHTML = '<div class="mono small text-center py-3" style="color:var(--accent)"><i class="fa-solid fa-shield-check me-1"></i>No vulnerabilities detected. Good posture!</div>';
    return;
  }
  el.innerHTML = recs.map(r => `
    <div class="rec-item sev-${(r.severity || 'low').toLowerCase()}">
      <div class="rec-sev" style="color:${riskColor(r.severity)}">${r.severity} — ${r.category}</div>
      <div class="rec-issue">${escHtml(r.issue)}</div>
      <div class="rec-action"><i class="fa-solid fa-arrow-right me-1"></i>${escHtml(r.action)}</div>
    </div>
  `).join('');
}

/* ── Charts ── */
function initCharts() {
  Chart.defaults.color = '#8b949e';
  Chart.defaults.borderColor = '#30363d';
  Chart.defaults.font.family = "'JetBrains Mono', monospace";
  Chart.defaults.font.size = 11;

  // Trend chart
  const trendCtx = document.getElementById('trendChart').getContext('2d');
  const trendGrad = trendCtx.createLinearGradient(0, 0, 0, 200);
  trendGrad.addColorStop(0, 'rgba(0,255,136,0.25)');
  trendGrad.addColorStop(1, 'rgba(0,255,136,0)');

  trendChart = new Chart(trendCtx, {
    type: 'line',
    data: {
      labels: [],
      datasets: [{
        label: 'Security Score',
        data: [],
        borderColor: '#00ff88',
        backgroundColor: trendGrad,
        borderWidth: 2,
        pointBackgroundColor: '#00ff88',
        pointRadius: 4,
        pointHoverRadius: 6,
        fill: true,
        tension: 0.4
      }]
    },
    options: {
      responsive: true,
      interaction: { mode: 'index', intersect: false },
      plugins: {
        legend: { display: false },
        tooltip: {
          backgroundColor: '#1c2128',
          borderColor: '#30363d',
          borderWidth: 1,
          titleColor: '#00ff88',
          bodyColor: '#e6edf3',
        }
      },
      scales: {
        y: {
          min: 0, max: 100,
          grid: { color: 'rgba(48,54,61,0.5)' },
          ticks: {
            callback: v => v + '/100'
          }
        },
        x: {
          grid: { color: 'rgba(48,54,61,0.3)' }
        }
      }
    }
  });

  // Factor doughnut
  const factorCtx = document.getElementById('factorChart').getContext('2d');
  factorChart = new Chart(factorCtx, {
    type: 'doughnut',
    data: {
      labels: ['Firewall', 'Antivirus', 'Processes', 'Ports', 'Network', 'USB', 'Updates'],
      datasets: [{
        data: [25, 20, 15, 15, 10, 5, 10],
        backgroundColor: ['#00ff8815', '#00bfff15', '#ffcc0015', '#ff660015', '#ff004015', '#8b949e15', '#00ff8815'],
        borderColor: ['#00ff88', '#00bfff', '#ffcc00', '#ff6600', '#ff0040', '#8b949e', '#00ff88'],
        borderWidth: 1.5
      }]
    },
    options: {
      responsive: true,
      cutout: '68%',
      plugins: {
        legend: {
          display: true,
          position: 'bottom',
          labels: { boxWidth: 10, padding: 8, font: { size: 9 } }
        },
        tooltip: {
          backgroundColor: '#1c2128',
          borderColor: '#30363d',
          borderWidth: 1,
          callbacks: {
            label: ctx => ` Score: ${ctx.raw}/${[25,20,15,15,10,5,10][ctx.dataIndex]}`
          }
        }
      }
    }
  });

  // Load existing history into trend chart
  loadTrendHistory();
}

async function loadTrendHistory() {
  try {
    const r = await fetch(`${API}/api/history?limit=20`);
    const data = await r.json();
    if (!trendChart || !data.history) return;
    trendChart.data.labels = data.history.map(h => h.timestamp.substring(11, 16));
    trendChart.data.datasets[0].data = data.history.map(h => h.score);
    trendChart.update();
  } catch {}
}

function updateFactorChart(breakdown) {
  if (!factorChart || !breakdown) return;
  factorChart.data.labels = breakdown.map(b => b.label);
  factorChart.data.datasets[0].data = breakdown.map(b => b.score);
  const colors = breakdown.map(b => {
    if (b.pct === 100) return '#00ff88';
    if (b.pct >= 60)  return '#ffcc00';
    if (b.pct >= 30)  return '#ff6600';
    return '#ff0040';
  });
  factorChart.data.datasets[0].borderColor = colors;
  factorChart.data.datasets[0].backgroundColor = colors.map(c => c + '20');
  factorChart.update();
}

/* ── Data Table ── */
function switchTable(mode) {
  tableMode = mode;
  document.querySelectorAll('.tab-btn').forEach((b, i) => {
    b.classList.toggle('active', ['processes', 'ports', 'network'][i] === mode);
  });
  if (lastScanData) renderTable(lastScanData.system);
}

function renderTable(sys) {
  const el = document.getElementById('dataTable');
  if (!sys) {
    el.innerHTML = '<div class="mono small text-muted text-center py-3">No data</div>';
    return;
  }

  if (tableMode === 'processes') {
    document.getElementById('tableTabLabel').textContent = 'Top CPU Processes';
    const procs = sys.processes?.top_cpu || [];
    const sus = sys.processes?.suspicious_processes || [];
    const all = [...sus.map(p => ({ ...p, _sus: true })), ...procs.filter(p => !sus.find(s => s.pid === p.pid))].slice(0, 15);
    el.innerHTML = `<table class="cyber-table">
      <thead><tr><th>PID</th><th>Name</th><th>CPU%</th><th>Mem%</th><th></th></tr></thead>
      <tbody>${all.map(p => `
        <tr>
          <td class="mono-cell">${p.pid}</td>
          <td title="${escHtml(p.name)}">${escHtml((p.name || '').substring(0, 20))}</td>
          <td class="mono-cell">${p.cpu_percent ?? '—'}</td>
          <td class="mono-cell">${typeof p.memory_percent === 'number' ? p.memory_percent.toFixed(1) : '—'}</td>
          <td>${p._sus || p.suspicious ? '<span class="badge-sus">SUSPICIOUS</span>' : ''}</td>
        </tr>`).join('')}
      </tbody></table>`;

  } else if (tableMode === 'ports') {
    document.getElementById('tableTabLabel').textContent = 'Open Ports';
    const ports = sys.ports?.open_ports || [];
    el.innerHTML = `<table class="cyber-table">
      <thead><tr><th>Port</th><th>Service</th><th>Status</th></tr></thead>
      <tbody>${ports.map(p => `
        <tr>
          <td class="mono-cell">${p.port}</td>
          <td>${escHtml(p.service || 'Unknown')}</td>
          <td>${p.suspicious ? '<span class="badge-sus">SUSPECT</span>' : '<span style="color:var(--muted);font-size:0.65rem">Open</span>'}</td>
        </tr>`).join('')}
      </tbody></table>`;

  } else {
    document.getElementById('tableTabLabel').textContent = 'Network Connections';
    const conns = [...(sys.network?.suspicious_connections || []), ...(sys.network?.external_connections || [])].slice(0, 15);
    el.innerHTML = `<table class="cyber-table">
      <thead><tr><th>Local</th><th>Remote</th><th>Status</th></tr></thead>
      <tbody>${conns.map(c => `
        <tr>
          <td class="mono-cell" title="${c.laddr}">${(c.laddr || '').substring(0, 18)}</td>
          <td class="mono-cell" title="${c.raddr}">${(c.raddr || '—').substring(0, 18)}</td>
          <td class="mono-cell" style="font-size:0.6rem;color:var(--muted)">${c.status || ''}</td>
        </tr>`).join('')}
      </tbody></table>`;
  }
}

/* ── History ── */
async function loadHistory() {
  try {
    const r = await fetch(`${API}/api/scans?limit=10`);
    const data = await r.json();
    const el = document.getElementById('historyList');
    if (!data.scans || data.scans.length === 0) {
      el.innerHTML = '<div class="mono small text-muted text-center py-2">No scans yet</div>';
      return;
    }
    el.innerHTML = data.scans.map(s => {
      const col = s.risk_color || riskColor(s.risk_category);
      const ts = new Date(s.timestamp);
      return `<div class="history-item" onclick="loadScanDetail('${s.id}')">
        <div class="history-score" style="color:${col}">${s.score}</div>
        <div class="history-meta">
          <div class="history-cat" style="color:${col}">${s.risk_category}</div>
          <div class="history-time">${ts.toLocaleDateString()} ${ts.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' })}</div>
        </div>
        <i class="fa-solid fa-chevron-right" style="color:var(--muted);font-size:0.6rem"></i>
      </div>`;
    }).join('');
  } catch {}
}

async function loadScanDetail(id) {
  try {
    const r = await fetch(`${API}/api/scans/${id}`);
    const s = await r.json();
    if (s.error) return;
    updateRecommendations(s.recommendations || []);
    updateFactorChart(s.factor_breakdown || []);
    document.getElementById('scoreValue').textContent = s.score;
    const col = s.risk_color || riskColor(s.risk_category);
    document.getElementById('scoreValue').style.color = col;
    drawGauge(s.score, col);
    const badge = document.getElementById('riskBadge');
    badge.textContent = s.risk_category;
    badge.className = 'risk-badge mt-3 risk-' + s.risk_category.toLowerCase();
    currentScanId = id;
    document.getElementById('reportBtn').disabled = false;
  } catch {}
}

/* ── Statistics ── */
async function loadStats() {
  try {
    const r = await fetch(`${API}/api/statistics`);
    const s = await r.json();
    const el = document.getElementById('statsPanel');
    el.innerHTML = `
      <div class="stat-cell"><span class="stat-val">${s.total_scans}</span><span class="stat-key">Total Scans</span></div>
      <div class="stat-cell"><span class="stat-val">${s.avg_score || '—'}</span><span class="stat-key">Avg Score</span></div>
      <div class="stat-cell"><span class="stat-val">${s.min_score ?? '—'}</span><span class="stat-key">Min Score</span></div>
      <div class="stat-cell"><span class="stat-val">${s.max_score ?? '—'}</span><span class="stat-key">Max Score</span></div>
    `;
  } catch {}
}

/* ── ML Info ── */
async function loadMLInfo() {
  try {
    const r = await fetch(`${API}/api/ml/info`);
    const d = await r.json();
    if (d.available && d.trained) {
      setCtrl('ctrl-ml', true,
        `RF+XGB — ${d.clf_accuracy}% acc`);
    }
  } catch {}
}

/* ── Report Generation ── */
async function generateReport() {
  if (!currentScanId) { showToast('Run a scan first', 'warn'); return; }
  const btn = document.getElementById('reportBtn');
  btn.disabled = true;
  showToast('📄 Generating PDF report…', 'info');
  try {
    const r = await fetch(`${API}/api/report/generate/${currentScanId}`, { method: 'POST' });
    const d = await r.json();
    if (d.error) { showToast('❌ ' + d.error, 'danger'); return; }
    showToast(`✅ Report ready: ${d.filename}`, 'success');
    const a = document.createElement('a');
    a.href = `${API}${d.download_url}`;
    a.download = d.filename;
    a.click();
  } catch (e) {
    showToast('❌ ' + e.message, 'danger');
  } finally {
    btn.disabled = false;
  }
}

/* ── Toast ── */
function showToast(msg, type = 'info') {
  const toastEl = document.getElementById('liveToast');
  document.getElementById('toastMsg').textContent = msg;
  const colorMap = { success: 'var(--accent)', danger: 'var(--danger)', warn: 'var(--warn)', info: 'var(--accent2)' };
  toastEl.style.borderColor = (colorMap[type] || 'var(--border)') + ' !important';
  const toast = new bootstrap.Toast(toastEl, { delay: 4000 });
  toast.show();
}

/* ── Helpers ── */
function escHtml(str) {
  if (!str) return '';
  return String(str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
