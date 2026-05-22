'use strict';

/* ── Carbon g100 chart palette ── */
const SEV_COLOR = {
  CRITICAL: '#da1e28', HIGH: '#ff832b',
  MEDIUM: '#f1c21b',  LOW: '#42be65',
  NONE: '#525252',    UNKNOWN: '#6f6f6f'
};
const DV = [
  '#6929c4','#1192e8','#005d5d','#9f1853','#fa4d56',
  '#198038','#002d9c','#ee538b','#b28600','#009d9a',
  '#012749','#8a3800','#1cefff','#4589ff'
];

/* ── Global state ── */
let DATA = null;
let CHARTS = {};

/* ── Chart.js defaults — Carbon style ── */
Chart.defaults.font.family  = "'IBM Plex Sans','Helvetica Neue',Arial,sans-serif";
Chart.defaults.font.size    = 12;
Chart.defaults.color        = '#c6c6c6';
Chart.defaults.borderColor  = '#393939';
Chart.defaults.plugins.legend.display = false;
Chart.defaults.plugins.tooltip.backgroundColor = '#393939';
Chart.defaults.plugins.tooltip.borderColor     = '#525252';
Chart.defaults.plugins.tooltip.borderWidth     = 1;
Chart.defaults.plugins.tooltip.titleFont       = { family: "'IBM Plex Mono',monospace", size: 12 };
Chart.defaults.plugins.tooltip.bodyFont        = { family: "'IBM Plex Sans',sans-serif", size: 12 };
Chart.defaults.plugins.tooltip.padding         = 12;
Chart.defaults.plugins.tooltip.cornerRadius    = 0;

/* ════════════════════════════════════════════════
   FILE LOADING
   ════════════════════════════════════════════════ */
document.getElementById('json-file-input').addEventListener('change', e => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = ev => {
    try {
      const json = JSON.parse(ev.target.result);
      initDashboard(json);
    } catch(err) {
      setStatus('JSON inválido', 'err');
    }
  };
  reader.readAsText(file);
});

/* Drag & drop — whole page */
document.body.addEventListener('dragover', e => {
  e.preventDefault();
  document.getElementById('empty-state').classList.add('drag-over');
});
document.body.addEventListener('dragleave', () => {
  document.getElementById('empty-state').classList.remove('drag-over');
});
document.body.addEventListener('drop', e => {
  e.preventDefault();
  document.getElementById('empty-state').classList.remove('drag-over');
  const file = e.dataTransfer.files[0];
  if (!file || !file.name.endsWith('.json')) { setStatus('Solo archivos .json', 'err'); return; }
  const reader = new FileReader();
  reader.onload = ev => {
    try { initDashboard(JSON.parse(ev.target.result)); }
    catch { setStatus('JSON inválido', 'err'); }
  };
  reader.readAsText(file);
});

/* Auto-fetch nvd_data.json when served locally */
(async () => {
  try {
    const res = await fetch('./nvd_data.json');
    if (!res.ok) return;
    const json = await res.json();
    initDashboard(json);
  } catch { /* silencioso */ }
})();

function setStatus(msg, cls='') {
  const el = document.getElementById('file-status');
  el.textContent = msg; el.className = 'file-status ' + cls;
}

/* ════════════════════════════════════════════════
   INIT DASHBOARD
   ════════════════════════════════════════════════ */
function showLoading(msg='Procesando datos...') {
  document.getElementById('loading-msg').textContent = msg;
  document.getElementById('loading-overlay').classList.remove('hidden');
}
function hideLoading() {
  document.getElementById('loading-overlay').classList.add('hidden');
}

function initDashboard(data) {
  showLoading('Renderizando dashboard...');
  DATA = data;
  window.DATA = data;

  // swap views
  document.getElementById('empty-state').style.display = 'none';
  document.getElementById('dashboard').style.display = 'block';
  document.getElementById('nvd-footer').style.display = 'flex';

  // destroy old charts
  Object.values(CHARTS).forEach(c => c.destroy());
  CHARTS = {};

  setTimeout(() => {
    renderPageHeader();
    renderStatTiles();
    populateVendorSelect();
    renderDonut();
    renderAxiomVerification();
    renderHistogram();
    renderTimeSeries();
    renderSmallCharts();
    renderIndependence();
    renderProbabilities();
    renderMatrix();
    renderBayes();
    renderPercentiles();
    renderCombinatorial();
    renderCWETable();
    renderVendorChart();
    renderInterpretation();
    setStatus('✓ ' + (data.metadata?.total_cves?.toLocaleString() ?? '?') + ' CVEs cargados', 'ok');
    hideLoading();
  }, 60);
}

/* ── Page header ── */
function renderPageHeader() {
  const meta = DATA.metadata || {};
  const sum  = DATA.summary  || {};
  document.getElementById('ph-gen').textContent =
    meta.generated_at ? new Date(meta.generated_at).toLocaleString('es-MX') : '—';
  document.getElementById('ph-cvss').textContent =
    sum.with_cvss3 != null ? sum.with_cvss3.toLocaleString() : '—';
  document.getElementById('footer-gen').textContent =
    'Generado: ' + (meta.generated_at ? new Date(meta.generated_at).toLocaleString('es-MX') : '—');
}

/* ── Stat tiles ── */
function renderStatTiles() {
  const s = DATA.summary || {};
  const sc = s.severity_counts || {};
  const total = s.total || 0;

  setText('st-total', (total).toLocaleString());
  setText('st-total-sub', `${s.with_cvss3?.toLocaleString() ?? '—'} con CVSS3`);

  setText('st-score', s.score_mean != null ? s.score_mean.toFixed(1) : '—');
  setText('st-score-sub', `Mediana: ${s.score_median ?? '—'} · σ ${s.score_std ?? '—'}`);

  const crit = sc.CRITICAL || 0;
  setText('st-crit', crit.toLocaleString());
  setText('st-crit-sub', pct(crit, total) + '% del total');

  const high = sc.HIGH || 0;
  setText('st-high', high.toLocaleString());
  setText('st-high-sub', pct(high, total) + '% del total');
}

/* ── Severity Donut ── */
function renderDonut() {
  const dist  = DATA.distributions?.severity || {};
  const order = ['CRITICAL','HIGH','MEDIUM','LOW','NONE','UNKNOWN'];
  const labels = [], vals = [], colors = [];
  order.forEach(k => {
    if (dist[k]) {
      labels.push(k);
      vals.push(dist[k].count);
      colors.push(SEV_COLOR[k] || '#525252');
    }
  });

  CHARTS.donut = new Chart(document.getElementById('chart-donut'), {
    type: 'doughnut',
    data: { labels, datasets: [{ data: vals, backgroundColor: colors, borderWidth: 0, hoverOffset: 4 }] },
    options: {
      responsive: true, maintainAspectRatio: false,
      cutout: '72%',
      plugins: {
        legend: { display: false },
        tooltip: {
          callbacks: {
            label: ctx => ` ${ctx.parsed.toLocaleString()} CVEs (${pct(ctx.parsed, vals.reduce((a,b)=>a+b,0))}%)`
          }
        }
      }
    }
  });

  /* Legend */
  const total = vals.reduce((a,b)=>a+b,0);
  const leg = document.getElementById('sev-legend');
  leg.innerHTML = '';
  labels.forEach((l,i) => {
    const p = pct(vals[i], total);
    leg.insertAdjacentHTML('beforeend', `
      <div class="sev-row">
        <div class="sev-square" style="background:${colors[i]}"></div>
        <div class="sev-name">${l}</div>
        <div class="sev-cnt">${vals[i].toLocaleString()}</div>
        <div class="sev-pct">${p}%</div>
      </div>
    `);
  });
}

/* ── Score Histogram ── */
function renderHistogram() {
  const records = DATA.records || [];
  const bins = new Array(10).fill(0);
  const binLabels = ['0–1','1–2','2–3','3–4','4–5','5–6','6–7','7–8','8–9','9–10'];
  records.forEach(r => {
    const s = r.cvss3_score;
    if (s == null) return;
    const idx = Math.min(Math.floor(s), 9);
    bins[idx]++;
  });

  /* Color bars by bin (green→yellow→red gradient) */
  const barColors = [
    '#42be65','#42be65','#57cc7a','#b8c000',
    '#f1c21b','#f1c21b','#ff832b','#ff832b',
    '#da1e28','#da1e28'
  ];

  CHARTS.hist = new Chart(document.getElementById('chart-histogram'), {
    type: 'bar',
    data: {
      labels: binLabels,
      datasets: [{
        data: bins, backgroundColor: barColors,
        borderWidth: 0, borderRadius: 0,
        hoverBackgroundColor: barColors.map(c => c + 'cc')
      }]
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: {
        tooltip: { callbacks: { label: c => ` ${c.parsed.y.toLocaleString()} CVEs` } }
      },
      scales: {
        x: {
          grid: { display: false },
          ticks: { font: { family: "'IBM Plex Mono',monospace", size: 11 } }
        },
        y: {
          grid: { color: '#393939' },
          ticks: { font: { family: "'IBM Plex Mono',monospace", size: 11 }, maxTicksLimit: 5 }
        }
      }
    }
  });
}

/* ── Monthly Time Series ── */
function renderTimeSeries() {
  const ts = DATA.time_series || {};
  const months = Object.keys(ts).sort();
  if (!months.length) return;

  const sevOrder = ['CRITICAL','HIGH','MEDIUM','LOW'];
  const datasets = sevOrder.map((sev, i) => ({
    label: sev,
    data: months.map(m => ts[m][sev] || 0),
    borderColor: SEV_COLOR[sev],
    backgroundColor: SEV_COLOR[sev] + '18',
    borderWidth: 1.5,
    pointRadius: months.length > 30 ? 0 : 2,
    pointHoverRadius: 4,
    fill: false,
    tension: 0.3,
  }));

  CHARTS.ts = new Chart(document.getElementById('chart-timeseries'), {
    type: 'line',
    data: { labels: months, datasets },
    options: {
      responsive: true, maintainAspectRatio: false,
      interaction: { mode: 'index', intersect: false },
      plugins: {
        legend: {
          display: true, position: 'bottom',
          labels: { boxWidth: 10, boxHeight: 2, padding: 16, color: '#c6c6c6',
            font: { family: "'IBM Plex Sans'", size: 12 } }
        }
      },
      scales: {
        x: {
          grid: { display: false },
          ticks: {
            font: { family: "'IBM Plex Mono',monospace", size: 10 },
            maxTicksLimit: 24, maxRotation: 45
          }
        },
        y: {
          grid: { color: '#393939' },
          ticks: { font: { family: "'IBM Plex Mono',monospace", size: 11 }, maxTicksLimit: 5 }
        }
      }
    }
  });
}

/* ── Small dimension charts (AV, AC, PR) ── */
function renderSmallCharts() {
  const dist = DATA.distributions || {};

  renderHBar('chart-av', dist.attack_vector, {
    NETWORK:'#1192e8', ADJACENT:'#005d5d', LOCAL:'#42be65', PHYSICAL:'#b28600', UNKNOWN:'#525252'
  });
  renderHBar('chart-ac', dist.attack_complexity, {
    LOW:'#da1e28', HIGH:'#42be65', UNKNOWN:'#525252'
  });
  renderHBar('chart-pr', dist.privileges_required, {
    NONE:'#da1e28', LOW:'#f1c21b', HIGH:'#42be65', UNKNOWN:'#525252'
  });
}

function renderHBar(id, distObj, colorMap) {
  if (!distObj) return;
  const labels = Object.keys(distObj);
  const vals   = labels.map(k => distObj[k].count);
  const colors = labels.map(k => colorMap[k] || '#525252');

  CHARTS[id] = new Chart(document.getElementById(id), {
    type: 'bar',
    data: { labels, datasets: [{ data: vals, backgroundColor: colors, borderWidth: 0, borderRadius: 0 }] },
    options: {
      indexAxis: 'y',
      responsive: true, maintainAspectRatio: false,
      plugins: {
        tooltip: { callbacks: { label: c => ` ${c.parsed.x.toLocaleString()} CVEs` } }
      },
      scales: {
        x: {
          grid: { color: '#393939' },
          ticks: { font: { family: "'IBM Plex Mono',monospace", size: 10 }, maxTicksLimit: 4 }
        },
        y: {
          grid: { display: false },
          ticks: { font: { family: "'IBM Plex Mono',monospace", size: 11 } }
        }
      }
    }
  });
}

/* ── Probability Cards ── */
function renderProbabilities() {
  const p = DATA.probabilities || {};

  const net = p.p_network_exploitable ?? 0;
  const lc  = p.p_low_complexity ?? 0;
  const cia = p.p_high_cia_impact ?? 0;
  const exp = p.expected_cvss ?? 0;
  const s   = DATA.summary || {};

  setText('p-network',  fmtPct(net));
  setText('p-lowcomp',  fmtPct(lc));
  setText('p-cia',      fmtPct(cia));
  setText('p-expected', exp ? exp.toFixed(2) : '—');
  setText('p-median',   s.score_median ?? p.score_quartiles?.Q2 ?? '—');
  setText('p-std',      s.score_std ?? p.score_std ?? '—');
  setText('p-var',      p.score_variance != null ? p.score_variance.toFixed(3) : '—');

  setPct('pb-network', net);
  setPct('pb-lowcomp', lc);
  setPct('pb-cia',     cia);
  setPct('pb-expected', exp / 10);
}

/* ── Conditional Probability Matrix ── */
function renderMatrix() {
  const cond = DATA.probabilities?.p_av_given_severity || {};
  const sevs  = ['CRITICAL','HIGH','MEDIUM','LOW'];
  const avs   = ['NETWORK','ADJACENT','LOCAL','PHYSICAL','UNKNOWN'];

  const table = document.getElementById('matrix-table');
  table.innerHTML = '';

  /* Header row */
  const thead = table.createTHead();
  const hrow  = thead.insertRow();
  hrow.insertAdjacentHTML('beforeend', '<th>Severidad \\ Vector</th>');
  avs.forEach(av => hrow.insertAdjacentHTML('beforeend', `<th>${av}</th>`));
  hrow.insertAdjacentHTML('beforeend', '<th>Total</th>');

  /* Body rows */
  const tbody = table.createTBody();
  sevs.forEach(sev => {
    const row = tbody.insertRow();
    row.insertAdjacentHTML('beforeend',
      `<td style="font-family:var(--font-mono);color:${SEV_COLOR[sev]};font-weight:500">${sev}</td>`);

    const condData = cond[sev] || {};
    let rowSum = 0;
    avs.forEach(av => {
      const val = condData[av] ?? 0;
      rowSum += val;
      const opacity = Math.round(val * 255).toString(16).padStart(2,'0');
      const cell = row.insertCell();
      cell.innerHTML = `
        <div class="heat-bg" style="background:var(--cds-interactive);opacity:${val * 0.8}"></div>
        <span>${val > 0 ? (val * 100).toFixed(1) + '%' : '—'}</span>
      `;
      cell.style.position = 'relative';
    });

    /* Row total */
    const totCell = row.insertCell();
    totCell.innerHTML = `<span style="color:var(--cds-text-helper)">${rowSum > 0 ? (rowSum * 100).toFixed(0) + '%' : '—'}</span>`;
  });
}

/* ── Score Percentiles / Quartiles / Deciles ── */
function renderPercentiles() {
  const pcts  = DATA.probabilities?.score_percentiles || {};
  const decil = DATA.probabilities?.score_deciles || {};
  const quart = DATA.probabilities?.score_quartiles || {};
  const list  = document.getElementById('pct-list');
  list.innerHTML = '';

  // Build unified list: all deciles with Q / percentile labels
  const entries = [
    { key:'p10',  val: pcts.p10  ?? decil.d10,  label:'p10 / D1',             extra:'' },
    { key:'p25',  val: pcts.p25  ?? quart.Q1,   label:'p25 / Q1 (25%)',       extra: quart.Q1 ? `Q₁ = ${quart.Q1}` : '', accent: '#1cefff' },
    { key:'p50',  val: pcts.p50  ?? quart.Q2,   label:'p50 / Q2 — Mediana',   extra: quart.Q2 ? `Q₂ = ${quart.Q2}` : '', accent: '#4589ff' },
    { key:'p75',  val: pcts.p75  ?? quart.Q3,   label:'p75 / Q3 (75%)',       extra: quart.Q3 ? `Q₃ = ${quart.Q3}` : '', accent: '#1cefff' },
    { key:'p90',  val: pcts.p90  ?? decil.d90,  label:'p90 / D9',             extra:'' },
    { key:'p95',  val: pcts.p95,                label:'p95',                   extra:'' },
    { key:'p99',  val: pcts.p99,                label:'p99',                   extra:'' },
  ];

  entries.forEach(e => {
    const val = e.val ?? 0;
    const fillColor = e.accent || 'var(--dv-02)';
    list.insertAdjacentHTML('beforeend', `
      <div class="pct-item">
        <div class="pct-label" style="width:160px;font-size:11px;color:${e.accent||'var(--cds-text-helper)'}">
          ${e.label}
        </div>
        <div class="pct-track">
          <div class="pct-fill" style="width:${val/10*100}%;background:${fillColor}"></div>
        </div>
        <div class="pct-val" style="width:52px;color:${e.accent||'var(--cds-text-secondary)'}">
          ${val != null ? val.toFixed(1) : '—'}
        </div>
      </div>
    `);
  });

  // IQR summary line
  if (quart.IQR != null) {
    list.insertAdjacentHTML('beforeend', `
      <div style="margin-top:var(--s3);padding:var(--s2) var(--s3);
        background:var(--cds-layer-02);border:1px solid var(--cds-border-subtle-01);
        font-family:var(--font-mono);font-size:12px;color:var(--cds-text-secondary);
        display:flex;gap:var(--s5)">
        <span>IQR = Q3 − Q1 = <strong style="color:#1cefff">${quart.IQR}</strong></span>
        <span>Q1 = <strong style="color:#1cefff">${quart.Q1 ?? '—'}</strong></span>
        <span>Q2 (mediana) = <strong style="color:#4589ff">${quart.Q2 ?? '—'}</strong></span>
        <span>Q3 = <strong style="color:#1cefff">${quart.Q3 ?? '—'}</strong></span>
      </div>
    `);
  }
}

/* ── CWE Table ── */
function renderCWETable() {
  const cwes = DATA.top_cwe || [];
  const max  = cwes[0]?.count || 1;
  const tbody = document.getElementById('cwe-body');
  tbody.innerHTML = '';
  cwes.slice(0, 12).forEach(item => {
    const barW = Math.round(item.count / max * 100);
    tbody.insertAdjacentHTML('beforeend', `
      <tr>
        <td class="col-id">${item.name}</td>
        <td class="data-table__bar">
          <div class="mini-track"><div class="mini-fill" style="width:${barW}%"></div></div>
        </td>
        <td class="col-cnt">${item.count.toLocaleString()}</td>
        <td class="col-pct">${item.pct.toFixed(1)}%</td>
      </tr>
    `);
  });
}

/* ── Vendor Horizontal Bar Chart ── */
function renderVendorChart() {
  const vendors = (DATA.top_vendors || []).slice(0, 12);
  const labels  = vendors.map(v => v.name || 'N/A');
  const vals    = vendors.map(v => v.count);

  CHARTS.vendors = new Chart(document.getElementById('chart-vendors'), {
    type: 'bar',
    data: {
      labels,
      datasets: [{
        data: vals,
        backgroundColor: DV.slice(0, labels.length),
        borderWidth: 0, borderRadius: 0
      }]
    },
    options: {
      indexAxis: 'y',
      responsive: true, maintainAspectRatio: false,
      plugins: {
        tooltip: { callbacks: { label: c => ` ${c.parsed.x.toLocaleString()} CVEs` } }
      },
      scales: {
        x: {
          grid: { color: '#393939' },
          ticks: { font: { family: "'IBM Plex Mono',monospace", size: 10 }, maxTicksLimit: 5 }
        },
        y: {
          grid: { display: false },
          ticks: { font: { family: "'IBM Plex Mono',monospace", size: 11 } }
        }
      }
    }
  });
}

/* ════════════════════════════════════════════════
   DEMO DATA GENERATOR
   ════════════════════════════════════════════════ */
function loadDemoData() {
  const now = new Date();
  const total = 4823;
  const sevCnts = { CRITICAL:681, HIGH:1642, MEDIUM:1905, LOW:512, UNKNOWN:83 };
  const records = generateDemoRecords(total);

  const data = {
    metadata: {
      generated_at: now.toISOString(),
      total_cves: total,
      source: 'DEMO — National Vulnerability Database (NVD) API v2.0'
    },
    summary: {
      total, with_cvss3: 4740,
      score_mean: 7.12, score_median: 7.5, score_std: 1.98,
      score_min: 0.1, score_max: 10.0,
      severity_counts: sevCnts
    },
    distributions: {
      severity: objToDist(sevCnts, total),
      attack_vector: objToDist({ NETWORK:3356, LOCAL:971, ADJACENT:384, PHYSICAL:112 }, total),
      attack_complexity: objToDist({ LOW:3940, HIGH:883 }, total),
      privileges_required: objToDist({ NONE:2860, LOW:1341, HIGH:622 }, total),
      user_interaction: objToDist({ NONE:3410, REQUIRED:1413 }, total),
      scope: objToDist({ UNCHANGED:3914, CHANGED:909 }, total),
      confidentiality: objToDist({ HIGH:2943, LOW:1023, NONE:857 }, total),
      integrity: objToDist({ HIGH:2711, LOW:1187, NONE:925 }, total),
      availability: objToDist({ HIGH:2480, LOW:1043, NONE:1300 }, total),
      status: objToDist({ Analyzed:3910, 'Awaiting Analysis':680, Modified:233 }, total)
    },
    time_series: generateDemoTimeSeries(14),
    probabilities: {
      p_severity: { CRITICAL:.141, HIGH:.340, MEDIUM:.395, LOW:.106, UNKNOWN:.017 },
      axiom2_sum: 0.9990,
      p_crit_or_high: 0.481,
      p_av_given_severity: {
        CRITICAL: { NETWORK:.78, LOCAL:.14, ADJACENT:.06, PHYSICAL:.02 },
        HIGH:     { NETWORK:.71, LOCAL:.21, ADJACENT:.07, PHYSICAL:.01 },
        MEDIUM:   { NETWORK:.64, LOCAL:.24, ADJACENT:.08, PHYSICAL:.04 },
        LOW:      { NETWORK:.55, LOCAL:.32, ADJACENT:.09, PHYSICAL:.04 }
      },
      p_network_exploitable: 0.696,
      p_high_cia_impact:     0.312,
      p_low_complexity:      0.817,
      expected_cvss: 7.12,
      score_variance: 3.920,
      score_std:      1.980,
      score_percentiles: { p10:4.3, p25:6.1, p50:7.5, p75:8.8, p90:9.3, p95:9.6, p99:9.9 },
      score_deciles: { d10:4.3, d20:5.2, d30:5.9, d40:6.7, d50:7.5, d60:7.9, d70:8.3, d80:8.7, d90:9.3 },
      score_quartiles: { Q1:6.1, Q2:7.5, Q3:8.8, IQR:2.7 },
      independence: {
        p_A: 0.696,
        p_B: 0.817,
        p_A_and_B_observed:    0.558,
        p_A_and_B_independent: 0.569,
        difference:    0.011,
        ratio:         0.981,
        are_approximately_independent: true
      },
      bayes_sev_given_net: {
        CRITICAL: { prior:0.141, likelihood:0.780, posterior:0.158 },
        HIGH:     { prior:0.340, likelihood:0.710, posterior:0.347 },
        MEDIUM:   { prior:0.395, likelihood:0.640, posterior:0.363 },
        LOW:      { prior:0.106, likelihood:0.550, posterior:0.084 },
        UNKNOWN:  { prior:0.017, likelihood:0.520, posterior:0.013 }
      },
      combinatorial: {
        n_total:                4823,
        n_critical:             681,
        n_high:                 1642,
        n_critical_high:        2323,
        C_n_2:                  11628003,
        C_crit_2:               231540,
        C_crit_high_2:          2694753,
        p_pair_both_critical:   0.019913,
        p_pair_both_crit_high:  0.231769,
        p_at_least_1_crit_in_3: 0.3621
      }
    },
    top_cwe: [
      { name:'CWE-79',  count:412, pct:8.54 },{ name:'CWE-89',  count:381, pct:7.90 },
      { name:'CWE-787', count:362, pct:7.51 },{ name:'CWE-22',  count:287, pct:5.95 },
      { name:'CWE-352', count:241, pct:4.99 },{ name:'CWE-434', count:218, pct:4.52 },
      { name:'CWE-200', count:197, pct:4.08 },{ name:'CWE-416', count:183, pct:3.79 },
      { name:'CWE-502', count:161, pct:3.34 },{ name:'CWE-20',  count:148, pct:3.07 },
      { name:'CWE-125', count:134, pct:2.78 },{ name:'CWE-476', count:119, pct:2.47 }
    ],
    top_vendors: [
      { name:'microsoft',  count:524, pct:10.9 },{ name:'google',     count:389, pct:8.1 },
      { name:'linux',      count:341, pct:7.1  },{ name:'apple',      count:298, pct:6.2 },
      { name:'oracle',     count:271, pct:5.6  },{ name:'cisco',      count:248, pct:5.1 },
      { name:'adobe',      count:214, pct:4.4  },{ name:'debian',     count:189, pct:3.9 },
      { name:'redhat',     count:176, pct:3.7  },{ name:'wordpress',  count:154, pct:3.2 },
      { name:'ibm',        count:138, pct:2.9  },{ name:'nginx',      count:112, pct:2.3 }
    ],
    records
  };

  document.getElementById('ph-eyebrow').textContent = '⚠ MODO DEMO — Datos sintéticos para visualización';
  initDashboard(data);
}

function objToDist(obj, total) {
  return Object.fromEntries(
    Object.entries(obj).map(([k,v]) => [k, { count:v, pct: +(v/total*100).toFixed(2) }])
  );
}

function generateDemoRecords(n) {
  const sevs = ['CRITICAL','HIGH','HIGH','MEDIUM','MEDIUM','MEDIUM','LOW'];
  const avs  = ['NETWORK','NETWORK','NETWORK','LOCAL','ADJACENT','PHYSICAL'];
  const acs  = ['LOW','LOW','LOW','HIGH'];
  const scores = { CRITICAL:[8.5,10], HIGH:[7,8.9], MEDIUM:[4,6.9], LOW:[0.1,3.9] };
  const records = [];
  for (let i = 0; i < n; i++) {
    const sev = sevs[Math.floor(Math.random() * sevs.length)];
    const [lo, hi] = scores[sev];
    const score = +(lo + Math.random() * (hi - lo)).toFixed(1);
    records.push({ cvss3_score: score, severity: sev,
      attack_vector: avs[Math.floor(Math.random()*avs.length)],
      attack_complexity: acs[Math.floor(Math.random()*acs.length)] });
  }
  return records;
}

function generateDemoTimeSeries(months) {
  const ts = {};
  const now = new Date();
  for (let i = months - 1; i >= 0; i--) {
    const d = new Date(now.getFullYear(), now.getMonth() - i, 1);
    const key = `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}`;
    const base = 280 + Math.random() * 120;
    ts[key] = {
      total:    Math.round(base),
      CRITICAL: Math.round(base * (.12 + Math.random()*.04)),
      HIGH:     Math.round(base * (.32 + Math.random()*.06)),
      MEDIUM:   Math.round(base * (.38 + Math.random()*.06)),
      LOW:      Math.round(base * (.10 + Math.random()*.04))
    };
  }
  return ts;
}

/* ════════════════════════════════════════════════
   ① AXIOM VERIFICATION
   ════════════════════════════════════════════════ */
function renderAxiomVerification() {
  const p = DATA.probabilities || {};
  const psev = p.p_severity || {};

  // Axiom 2: sum of all P(si) = 1
  const ax2sum = p.axiom2_sum ??
    parseFloat(Object.values(psev).reduce((a,b) => a + b, 0).toFixed(4));
  const ax2ok  = Math.abs(ax2sum - 1) < 0.005;

  // Axiom 3: P(CRIT ∪ HIGH) = P(CRIT) + P(HIGH)
  const pCrit = psev.CRITICAL ?? 0;
  const pHigh = psev.HIGH ?? 0;
  const ax3val = p.p_crit_or_high ?? parseFloat((pCrit + pHigh).toFixed(4));

  const ax2el = document.getElementById('ax2-val');
  const ax3el = document.getElementById('ax3-val');
  const ax2ch = document.getElementById('ax2-check');

  if (ax2el) {
    ax2el.textContent = `Σ = ${ax2sum.toFixed(4)} ${ax2ok ? '✓' : '≈1 (redondeo)'}`;
    ax2el.style.color = ax2ok ? 'var(--cds-support-success)' : 'var(--cds-support-warning)';
  }
  if (ax2ch) ax2ch.textContent = ax2ok ? '✓' : '~';
  if (ax3el) {
    ax3el.textContent = `P(C∪H) = ${fmtPct(ax3val)}`;
    ax3el.style.color = 'var(--cds-text-primary)';
  }
}

/* ════════════════════════════════════════════════
   ② INDEPENDENCE TEST
   ════════════════════════════════════════════════ */
function renderIndependence() {
  const el = document.getElementById('independence-display');
  if (!el) return;
  const p   = DATA.probabilities || {};
  const ind = p.independence || {};

  // Fallback: compute from marginals if independence key not present
  const pA  = ind.p_A ?? p.p_network_exploitable ?? 0;
  const pB  = ind.p_B ?? p.p_low_complexity ?? 0;
  const obs = ind.p_A_and_B_observed   ?? null;
  const teo = ind.p_A_and_B_independent ?? parseFloat((pA * pB).toFixed(4));
  const diff = obs != null
    ? parseFloat(Math.abs(obs - teo).toFixed(4))
    : null;
  const isIndep = ind.are_approximately_independent
    ?? (diff != null ? diff < 0.02 : null);

  const obsDisplay = obs != null ? fmtPct(obs) : '—';
  const diffDisplay = diff != null ? diff.toFixed(4) : '—';
  const verdictClass = isIndep === true ? 'ind' : isIndep === false ? 'dep' : '';
  const verdictText  = isIndep === true
    ? '✓ Aproximadamente Independientes — |diferencia| < 2%'
    : isIndep === false
      ? '⚠ Eventos Dependientes — P(A∩B) ≠ P(A)·P(B) con diferencia significativa'
      : '— Datos insuficientes para determinar independencia';

  el.innerHTML = `
    <div class="indep-grid">
      <div class="indep-cell">
        <div class="indep-cell__label">P(A) = P(AV:Network)</div>
        <div class="indep-cell__val">${fmtPct(pA)}</div>
        <div class="indep-cell__sub">Probabilidad marginal del evento A</div>
      </div>
      <div class="indep-cell">
        <div class="indep-cell__label">P(B) = P(AC:Low)</div>
        <div class="indep-cell__val">${fmtPct(pB)}</div>
        <div class="indep-cell__sub">Probabilidad marginal del evento B</div>
      </div>
      <div class="indep-cell">
        <div class="indep-cell__label">P(A)·P(B) — Teórico si independientes</div>
        <div class="indep-cell__val">${fmtPct(teo)}</div>
        <div class="indep-cell__sub">Producto de marginales</div>
      </div>
      <div class="indep-cell">
        <div class="indep-cell__label">P(A∩B) — Observado en datos</div>
        <div class="indep-cell__val">${obsDisplay}</div>
        <div class="indep-cell__sub">Proporción real de CVEs con ambas condiciones</div>
      </div>
      <div class="indep-cell">
        <div class="indep-cell__label">|Diferencia|</div>
        <div class="indep-cell__val" style="color:${diff!=null&&diff<0.02?'var(--cds-support-success)':'var(--sev-high)'}">${diffDisplay}</div>
        <div class="indep-cell__sub">Umbral: &lt; 0.02 → independientes</div>
      </div>
      <div class="indep-cell">
        <div class="indep-cell__label">Ratio P(A∩B) / P(A)·P(B)</div>
        <div class="indep-cell__val">${ind.ratio != null ? ind.ratio.toFixed(3) : (obs&&teo ? (obs/teo).toFixed(3) : '—')}</div>
        <div class="indep-cell__sub">1.000 = perfectamente independientes</div>
      </div>
    </div>
    <div class="indep-verdict ${verdictClass}">${verdictText}</div>
    <div class="indep-desc">
      Dos eventos A y B son independientes si y solo si <strong>P(A∩B) = P(A)·P(B)</strong>.
      Si la proporción de CVEs explotables por red con baja complejidad coincide con el producto
      de sus probabilidades marginales, concluimos que el vector de ataque y la complejidad
      no están correlacionados — lo cual sería favorable para modelos probabilísticos independientes.
    </div>
  `;
}

/* ════════════════════════════════════════════════
   ④ BAYES THEOREM
   ════════════════════════════════════════════════ */
function renderBayes() {
  const el = document.getElementById('bayes-display');
  if (!el) return;
  const p       = DATA.probabilities || {};
  const bayesDB = p.bayes_sev_given_net || {};
  const pNet    = p.p_network_exploitable ?? 0;
  const psev    = p.p_severity || p.p_av_given_severity || {};

  // Build cards for CRITICAL, HIGH, MEDIUM, LOW
  const sevOrder = ['CRITICAL','HIGH','MEDIUM','LOW'];

  const cardsHtml = sevOrder.map(sev => {
    const b    = bayesDB[sev] || {};
    // prior
    const prior = b.prior != null ? b.prior
      : (p.p_severity?.[sev] ?? 0);
    // likelihood
    const pAvGivenSev = p.p_av_given_severity?.[sev] || {};
    const likelih = b.likelihood != null ? b.likelihood
      : (pAvGivenSev.NETWORK ?? 0);
    // posterior
    const posterior = b.posterior != null ? b.posterior
      : (pNet > 0 ? parseFloat((likelih * prior / pNet).toFixed(4)) : 0);

    const col = SEV_COLOR[sev] || '#c6c6c6';
    return `
      <div class="bayes-card" style="border-top-color:${col}">
        <div class="bayes-card__sev" style="color:${col}">${sev}</div>
        <div class="bayes-card__row">
          <span class="bayes-card__key">Prior P(S)</span>
          <span class="bayes-card__value">${fmtPct(prior)}</span>
        </div>
        <div class="bayes-card__row">
          <span class="bayes-card__key">P(AV:N|S)</span>
          <span class="bayes-card__value">${fmtPct(likelih)}</span>
        </div>
        <div class="bayes-card__row">
          <span class="bayes-card__key">P(AV:N)</span>
          <span class="bayes-card__value">${fmtPct(pNet)}</span>
        </div>
        <div class="bayes-card__row" style="border-top:1px solid ${col}40;padding-top:6px;margin-top:4px">
          <span class="bayes-card__key">Posterior P(S|AV:N)</span>
          <span class="bayes-card__value posterior" style="color:${col}">${fmtPct(posterior)}</span>
        </div>
      </div>`;
  }).join('');

  el.innerHTML = `
    <div class="bayes-formula-strip">
      P(S | AV:Network) = P(AV:Network | S) · P(S) / P(AV:Network)
      &nbsp;·&nbsp; Prior → Likelihood → Posterior
    </div>
    <div class="bayes-grid">${cardsHtml}</div>
    <div class="indep-desc" style="margin-top:var(--s3)">
      El Teorema de Bayes <strong>invierte la condicional</strong>: en lugar de P(AV|Severidad) —ya conocida en la
      matriz—, calculamos P(Severidad|AV:Network). La probabilidad <em>prior</em> P(S) es la distribución
      marginal de severidad; la <em>posterior</em> P(S|AV:N) es la probabilidad actualizada tras observar
      que el vector de ataque es de red. Una posterior más alta que el prior indica correlación positiva.
    </div>
  `;
}

/* ════════════════════════════════════════════════
   ⑥ COMBINATORIAL ANALYSIS
   ════════════════════════════════════════════════ */
function renderCombinatorial() {
  const el = document.getElementById('combo-display');
  if (!el) return;
  const p     = DATA.probabilities || {};
  const combo = p.combinatorial || {};
  const s     = DATA.summary || {};
  const sc    = s.severity_counts || {};

  const nTotal    = combo.n_total    ?? s.total ?? 0;
  const nCrit     = combo.n_critical ?? sc.CRITICAL ?? 0;
  const nHigh     = combo.n_high     ?? sc.HIGH ?? 0;
  const nCritHigh = combo.n_critical_high ?? (nCrit + nHigh);

  const Cn2       = combo.C_n_2           ?? Math.floor(nTotal*(nTotal-1)/2);
  const Cc2       = combo.C_crit_2        ?? Math.floor(nCrit*(nCrit-1)/2);
  const Cch2      = combo.C_crit_high_2   ?? Math.floor(nCritHigh*(nCritHigh-1)/2);

  const pPairCrit = combo.p_pair_both_critical
    ?? (Cn2 > 0 ? (Cc2/Cn2) : 0);
  const pPairCritHigh = combo.p_pair_both_crit_high
    ?? (Cn2 > 0 ? (Cch2/Cn2) : 0);
  const pAt1Crit3 = combo.p_at_least_1_crit_in_3 ?? null;

  el.innerHTML = `
    <div class="combo-grid">
      <div class="combo-cell">
        <div class="combo-cell__label">Total de pares posibles C(n,2)</div>
        <div class="combo-cell__val">${Cn2.toLocaleString()}</div>
        <div class="combo-cell__formula">C(${nTotal.toLocaleString()}, 2) = n·(n−1)/2</div>
        <div class="combo-cell__prob" style="color:var(--cds-text-helper)">Espacio muestral de pares</div>
      </div>
      <div class="combo-cell">
        <div class="combo-cell__label">Pares crítico–crítico C(n_crit,2)</div>
        <div class="combo-cell__val">${Cc2.toLocaleString()}</div>
        <div class="combo-cell__formula">C(${nCrit.toLocaleString()}, 2) de ${nTotal.toLocaleString()} CVEs</div>
        <div class="combo-cell__prob">P = ${pPairCrit < 0.0001 ? pPairCrit.toExponential(3) : (pPairCrit*100).toFixed(4)+'%'}</div>
      </div>
      <div class="combo-cell">
        <div class="combo-cell__label">Pares (CRITICAL ∪ HIGH)–(CRIT ∪ HIGH)</div>
        <div class="combo-cell__val">${Cch2.toLocaleString()}</div>
        <div class="combo-cell__formula">C(${nCritHigh.toLocaleString()}, 2) — alto riesgo</div>
        <div class="combo-cell__prob">P = ${(pPairCritHigh*100).toFixed(3)}%</div>
      </div>
    </div>
    <div style="margin-top:var(--s4);display:grid;grid-template-columns:1fr 1fr;gap:var(--s3)">
      <div class="combo-cell" style="border-left-color:var(--sev-critical)">
        <div class="combo-cell__label">P(elegir par ambos CRITICAL)</div>
        <div class="combo-cell__val" style="font-size:28px;color:var(--sev-critical)">
          ${pPairCrit < 0.0001 ? pPairCrit.toExponential(3) : (pPairCrit*100).toFixed(4)+'%'}
        </div>
        <div class="combo-cell__formula">= C(${nCrit},2) / C(${nTotal.toLocaleString()},2)</div>
      </div>
      <div class="combo-cell" style="border-left-color:var(--dv-14)">
        <div class="combo-cell__label">P(≥ 1 CRITICAL en muestra de 3) — Hipergeométrica</div>
        <div class="combo-cell__val" style="font-size:28px;color:var(--dv-14)">
          ${pAt1Crit3 != null ? fmtPct(pAt1Crit3) : fmtPct(1 - Math.pow(1-nCrit/nTotal,3))}
        </div>
        <div class="combo-cell__formula">= 1 − P(0 críticos) = 1 − C(n−k,3)/C(n,3)</div>
      </div>
    </div>
    <div class="indep-desc" style="margin-top:var(--s3)">
      El análisis combinatorio cuantifica cuántas selecciones aleatorias del dataset producen subconjuntos
      de alto riesgo. <strong>C(n,r)</strong> cuenta combinaciones sin repetición. La distribución
      <strong>hipergeométrica</strong> modela la probabilidad de obtener exactamente k elementos críticos
      al muestrear r sin reemplazo de una población finita con K críticos de N totales.
    </div>
  `;
}

/* ════════════════════════════════════════════════
   ⑦ INTERPRETATION OF RESULTS
   ════════════════════════════════════════════════ */
function renderInterpretation() {
  const el = document.getElementById('interp-display');
  if (!el) return;
  const p  = DATA.probabilities || {};
  const s  = DATA.summary || {};
  const sc = s.severity_counts || {};
  const t  = s.total || 1;

  const pNet   = p.p_network_exploitable ?? 0;
  const pLow   = p.p_low_complexity ?? 0;
  const pCia   = p.p_high_cia_impact ?? 0;
  const pCrit  = p.p_severity?.CRITICAL ?? (sc.CRITICAL||0)/t;
  const expCvss = p.expected_cvss ?? 0;
  const quart  = p.score_quartiles || {};
  const ind    = p.independence || {};
  const combo  = p.combinatorial || {};

  // Risk level text
  const riskLevel = pCrit >= 0.2 ? 'ALTO' : pCrit >= 0.1 ? 'MODERADO' : 'BAJO';
  const riskColor = pCrit >= 0.2 ? 'var(--sev-critical)' : pCrit >= 0.1 ? 'var(--sev-high)' : 'var(--cds-support-success)';

  // Independence verdict
  const indepVerb = ind.are_approximately_independent === true ? 'son aproximadamente independientes' : 'muestran dependencia estadística';

  const pAtLeast1 = combo.p_at_least_1_crit_in_3
    ?? (1 - Math.pow(1 - pCrit, 3));

  el.innerHTML = `
    <div class="interp-grid">
      <div class="interp-card" style="border-left-color:var(--sev-critical)">
        <div class="interp-card__concept">① Axiomas de Probabilidad</div>
        <div class="interp-card__title">El espacio muestral está bien definido</div>
        <div class="interp-card__body">
          Las categorías de severidad {CRITICAL, HIGH, MEDIUM, LOW, NONE, UNKNOWN} forman
          una partición del espacio muestral Ω — son mutuamente excluyentes y exhaustivas.
          Se verifica el Axioma 2 (ΣP(si) = 1.0) y el Axioma 3 de aditividad:
          P(CRITICAL ∪ HIGH) = P(CRITICAL) + P(HIGH) = <strong>${fmtPct(pCrit + (p.p_severity?.HIGH ?? (sc.HIGH||0)/t))}</strong>.
        </div>
        <span class="interp-card__val" style="color:${riskColor}">Riesgo ${riskLevel}</span>
      </div>
      <div class="interp-card" style="border-left-color:var(--badge-indep,#f1c21b)">
        <div class="interp-card__concept">② Independencia de Eventos</div>
        <div class="interp-card__title">AV:Network y AC:Low ${indepVerb}</div>
        <div class="interp-card__body">
          El vector de ataque de red y la baja complejidad ${indepVerb} (|Δ| = ${ind.difference != null ? ind.difference.toFixed(4) : '—'}).
          ${ind.are_approximately_independent === false
            ? 'Esto implica que vulnerabilidades remotamente explotables tienden a tener mayor complejidad — correlación positiva entre facilidad de explotación y acceso remoto.'
            : 'Se pueden modelar como eventos independientes, simplificando el cálculo de probabilidades conjuntas como producto de marginales.'}
        </div>
      </div>
      <div class="interp-card" style="border-left-color:var(--dv-10)">
        <div class="interp-card__concept">③④ Probabilidad Condicional y Bayes</div>
        <div class="interp-card__title">Actualización bayesiana de creencias</div>
        <div class="interp-card__body">
          La probabilidad <em>prior</em> de una vuln. CRITICAL es <strong>${fmtPct(pCrit)}</strong>.
          Al observar que el vector es de red (AV:Network), Bayes actualiza esta creencia a
          <strong>${fmtPct(p.bayes_sev_given_net?.CRITICAL?.posterior ?? pCrit)}</strong> (posterior).
          La matriz condicional P(AV|S) revela que las vulnerabilidades CRITICAL tienen
          mayor propensión a ser explotadas por red que las de menor severidad.
        </div>
      </div>
      <div class="interp-card" style="border-left-color:var(--dv-14)">
        <div class="interp-card__concept">⑤ Variables Aleatorias</div>
        <div class="interp-card__title">Distribución del Score CVSS3</div>
        <div class="interp-card__body">
          El score CVSS3 se modela como variable aleatoria X con
          E[X] = <strong>${expCvss.toFixed(2)}</strong>,
          Q1 = ${quart.Q1 ?? '—'}, Q2 = ${quart.Q2 ?? '—'}, Q3 = ${quart.Q3 ?? '—'},
          IQR = ${quart.IQR ?? '—'}.
          El IQR concentrado en valores altos (7–9) indica que la distribución es asimétrica
          hacia la izquierda (skewed-left) — la mayoría de las vulnerabilidades son de puntuación elevada.
        </div>
        <span class="interp-card__val">E[X] = ${expCvss.toFixed(2)}</span>
      </div>
      <div class="interp-card" style="border-left-color:var(--cds-support-success)">
        <div class="interp-card__concept">⑥ Análisis Combinatorio</div>
        <div class="interp-card__title">Probabilidad de muestras críticas</div>
        <div class="interp-card__body">
          De los C(${(s.total||0).toLocaleString()}, 2) = ${(combo.C_n_2||0).toLocaleString()} pares posibles,
          solo <strong>${combo.C_crit_2?.toLocaleString() ?? '—'}</strong> son pares doble-crítico.
          Al tomar una muestra aleatoria de 3 CVEs del dataset, existe una probabilidad de
          <strong>${fmtPct(pAtLeast1)}</strong> de que al menos uno sea CRITICAL —
          calculado con distribución hipergeométrica (complemento de P(0 críticos)).
        </div>
        <span class="interp-card__val" style="color:var(--cds-support-success)">
          P(≥1 CRIT en 3) = ${fmtPct(pAtLeast1)}
        </span>
      </div>
      <div class="interp-card" style="border-left-color:var(--cds-interactive)">
        <div class="interp-card__concept">Conclusión General</div>
        <div class="interp-card__title">Panorama de riesgo del período analizado</div>
        <div class="interp-card__body">
          Con <strong>${fmtPct(pNet)}</strong> de vulnerabilidades explotables por red y
          <strong>${fmtPct(pLow)}</strong> de baja complejidad, el escenario de explotación
          remota sin condiciones especiales afecta a <strong>${fmtPct(p.p_network_exploitable && p.p_low_complexity
            ? (p.independence?.p_A_and_B_observed ?? pNet * pLow) : pNet * pLow)}</strong>
          del universo analizado. El impacto máximo en CIA simultáneo es del <strong>${fmtPct(pCia)}</strong>,
          representando el riesgo más severo para activos críticos de información.
        </div>
        <span class="interp-card__val">P(CIA=HIGH) = ${fmtPct(pCia)}</span>
      </div>
    </div>
  `;
}


/* ════════════════════════════════════════════════
   VULNERABILITY CALCULATOR
   ════════════════════════════════════════════════ */

/* Populate vendor dropdown from dataset */
function populateVendorSelect() {
  const sel = document.getElementById('calc-vendor');
  if (!sel) return;

  // Keep only "— Selecciona —"
  sel.innerHTML = '<option value="">— Selecciona —</option>';

  // Fixed curated list (always shown) with DATA-enriched counts
  const fixed = [
    'microsoft','linux','apple','cisco','apache','oracle',
    'adobe','google','ibm','nginx','wordpress','redhat',
    'debian','vmware','android','firefox','chrome','openssl',
    'php','python','java','kubernetes','docker','aws'
  ];

  const vendors = DATA?.top_vendors || [];
  const vendorMap = {};
  vendors.forEach(v => { vendorMap[v.name.toLowerCase()] = v; });

  fixed.forEach(v => {
    const info  = vendorMap[v];
    const label = info ? `${v} (${info.count} CVEs — ${info.pct.toFixed(1)}%)` : v;
    sel.insertAdjacentHTML('beforeend',
      `<option value="${v}" data-count="${info?.count || 0}" data-pct="${info?.pct || 0}">${label}</option>`);
  });

  // Append any extra vendors from dataset not in fixed list
  vendors.forEach(v => {
    if (!fixed.includes(v.name.toLowerCase())) {
      sel.insertAdjacentHTML('beforeend',
        `<option value="${v.name}" data-count="${v.count}" data-pct="${v.pct}">${v.name} (${v.count} CVEs)</option>`);
    }
  });
}

/* Main calculator function */
function runCalculator() {
  const vendor  = document.getElementById('calc-vendor').value;
  const av      = document.querySelector('input[name="calc-av"]:checked')?.value  || 'NETWORK';
  const pr      = document.querySelector('input[name="calc-pr"]:checked')?.value  || 'NONE';
  const patch   = document.querySelector('input[name="calc-patch"]:checked')?.value || 'no';
  const resultEl = document.getElementById('calc-result');

  if (!vendor) {
    resultEl.innerHTML = `<div class="calc-result-empty" style="color:var(--cds-support-warning)">
      ⚠ Selecciona al menos un vendor para continuar</div>`;
    return;
  }

  const p  = DATA?.probabilities || {};
  const sc = DATA?.summary?.severity_counts || {};
  const total = DATA?.summary?.total || 1;

  /* ── 1. P(vendor_exposed) — frecuencia relativa del vendor ── */
  const selOpt   = document.querySelector('#calc-vendor option:checked');
  const vendorPct = parseFloat(selOpt?.dataset.pct || 0);
  const vendorCount = parseInt(selOpt?.dataset.count || 0);
  // Normalised: if vendor not in dataset → assume low but non-zero base rate
  const pVendor = vendorCount > 0
    ? vendorCount / total
    : 0.02;  // fallback: 2% base

  /* ── 2. P(AV = selected) — probabilidad marginal del vector ── */
  const avDist = DATA?.distributions?.attack_vector || {};
  const pAV    = avDist[av]?.pct != null
    ? avDist[av].pct / 100
    : (av === 'NETWORK' ? 0.70 : av === 'ADJACENT' ? 0.08 : av === 'LOCAL' ? 0.18 : 0.04);

  /* ── 3. P(PR = selected) — probabilidad marginal de privilegios ── */
  const prDist = DATA?.distributions?.privileges_required || {};
  const pPR    = prDist[pr]?.pct != null
    ? prDist[pr].pct / 100
    : (pr === 'NONE' ? 0.59 : pr === 'LOW' ? 0.28 : 0.13);

  /* ── 4. Bayes: P(CRITICAL | AV) — probabilidad posterior ── */
  const bayesCrit = p.bayes_sev_given_net?.CRITICAL?.posterior
    ?? (p.p_severity?.CRITICAL ?? 0.14);
  const pCritGivenAV = av === 'NETWORK'
    ? bayesCrit
    : (av === 'ADJACENT' ? bayesCrit * 0.80 : av === 'LOCAL' ? bayesCrit * 0.55 : bayesCrit * 0.30);

  /* ── 5. Factor de parcheo (complemento) ── */
  const patchFactor = { no: 1.0, partial: 0.60, yes: 0.20 }[patch];

  /* ── 6. Independencia: P(AV) × P(PR) — asumimos independencia con test ── */
  const ind = p.independence || {};
  const useIndep = ind.are_approximately_independent !== false;
  // If independent: P(AV ∩ PR) = P(AV)·P(PR)
  // If dependent: adjust slightly with observed ratio
  const ratio = ind.ratio ?? 1.0;
  const pJoint = useIndep
    ? pAV * pPR
    : pAV * pPR * (ratio || 1.0);

  /* ── 7. Score de riesgo compuesto ── */
  //   Risk = P(vendor) × P(AV∩PR) × P(CRIT|AV) × PatchFactor × 100
  //   Normalizado a 0-100 con escala logarítmica para legibilidad
  const rawRisk = pVendor * pJoint * pCritGivenAV * patchFactor;
  // Scale: raw is very small — map to 0-100 using ln normalization
  // We treat rawRisk ≥ 0.001 as high risk threshold
  const SCALE = 100;
  const riskScore = Math.min(100, Math.round(
    (Math.log1p(rawRisk * 5000) / Math.log1p(5)) * SCALE
  ));

  /* ── 8. Análisis combinatorio: en el dataset, cuántos CVEs del vendor ── */
  const nVendorCVEs = vendorCount;
  const nCritVendor = Math.round(nVendorCVEs * pCritGivenAV);
  const comboC_n2   = nVendorCVEs > 1 ? Math.floor(nVendorCVEs*(nVendorCVEs-1)/2) : 0;
  const pAtLeast1   = nVendorCVEs > 0
    ? 1 - Math.pow(1 - pVendor, 3)
    : 0;

  /* ── 9. Risk level label ── */
  const riskLevel = riskScore >= 70 ? { label:'CRÍTICO',  color:'var(--sev-critical)', bg:'var(--sev-critical-bg)' }
    : riskScore >= 50               ? { label:'ALTO',     color:'var(--sev-high)',     bg:'var(--sev-high-bg)' }
    : riskScore >= 30               ? { label:'MODERADO', color:'var(--sev-medium)',   bg:'var(--sev-medium-bg)' }
    :                                 { label:'BAJO',     color:'var(--sev-low)',      bg:'var(--sev-low-bg)' };

  /* ── 10. Recomendaciones ── */
  const recs = [];
  if (av === 'NETWORK') recs.push('Implementa WAF y segmentación de red');
  if (pr === 'NONE')    recs.push('Habilita autenticación multifactor (MFA)');
  if (patch === 'no')   recs.push('Aplica parches críticos pendientes de inmediato');
  if (patch !== 'yes')  recs.push('Establece un ciclo de parcheo mensual automatizado');
  if (riskScore >= 50)  recs.push('Activa monitoreo continuo y SIEM');

  /* ── Gauge circumference ── */
  const R   = 60;
  const C   = 2 * Math.PI * R;
  const dashOffset = C - (riskScore / 100) * C;

  /* ── Render result ── */
  resultEl.innerHTML = `
    <!-- Gauge -->
    <div class="calc-gauge-wrap">
      <svg class="calc-gauge-svg" viewBox="0 0 160 160">
        <circle class="calc-gauge-track" cx="80" cy="80" r="${R}"/>
        <circle class="calc-gauge-fill"
          cx="80" cy="80" r="${R}"
          stroke="${riskLevel.color}"
          stroke-dasharray="${C}"
          stroke-dashoffset="${dashOffset}"
        />
      </svg>
      <div class="calc-gauge-center">
        <div class="calc-gauge-val" style="color:${riskLevel.color}">${riskScore}</div>
        <div class="calc-gauge-lbl">Riesgo /100</div>
      </div>
    </div>

    <!-- Risk badge -->
    <div class="calc-risk-badge" style="color:${riskLevel.color};border-color:${riskLevel.color};background:${riskLevel.bg}">
      Nivel de Riesgo: ${riskLevel.label}
    </div>

    <!-- Probability rows -->
    <div>
      <div class="calc-res-row">
        <span class="calc-res-key">P(vendor expuesto)</span>
        <span class="calc-res-val">${(pVendor*100).toFixed(2)}%</span>
      </div>
      <div class="calc-res-row">
        <span class="calc-res-key">P(AV=${av})</span>
        <span class="calc-res-val">${(pAV*100).toFixed(1)}%</span>
      </div>
      <div class="calc-res-row">
        <span class="calc-res-key">P(PR=${pr})</span>
        <span class="calc-res-val">${(pPR*100).toFixed(1)}%</span>
      </div>
      <div class="calc-res-row">
        <span class="calc-res-key">P(AV∩PR) ${useIndep ? '[indep.]' : '[dep.]'}</span>
        <span class="calc-res-val">${(pJoint*100).toFixed(2)}%</span>
      </div>
      <div class="calc-res-row">
        <span class="calc-res-key">P(CRITICAL|AV) — Bayes</span>
        <span class="calc-res-val" style="color:${riskLevel.color}">${(pCritGivenAV*100).toFixed(1)}%</span>
      </div>
      <div class="calc-res-row">
        <span class="calc-res-key">Factor de parcheo</span>
        <span class="calc-res-val">${(patchFactor*100).toFixed(0)}% de riesgo residual</span>
      </div>
      ${nVendorCVEs > 0 ? `
      <div class="calc-res-row">
        <span class="calc-res-key">CVEs del vendor en dataset</span>
        <span class="calc-res-val">${nVendorCVEs.toLocaleString()} (≈${nCritVendor} críticos)</span>
      </div>
      <div class="calc-res-row">
        <span class="calc-res-key">C(${nVendorCVEs},2) pares</span>
        <span class="calc-res-val">${comboC_n2.toLocaleString()}</span>
      </div>` : ''}
    </div>

    <!-- Formula -->
    <div class="calc-formula">
      Riesgo = P(vendor) × P(AV∩PR) × P(CRIT|AV) × Factor_Parcheo<br/>
      = ${(pVendor*100).toFixed(2)}% × ${(pJoint*100).toFixed(2)}% × ${(pCritGivenAV*100).toFixed(1)}% × ${patchFactor}<br/>
      P(AV∩PR): ${useIndep ? 'P(A)·P(B) — independientes ✓' : 'ajustado — eventos dependientes'}
    </div>

    ${recs.length ? `
    <div style="font-size:11px;color:var(--cds-text-helper);line-height:1.7;
      font-family:var(--font-mono);border-top:1px solid var(--cds-border-subtle-01);padding-top:var(--s3)">
      <strong style="color:var(--cds-text-secondary);text-transform:uppercase;letter-spacing:.06em">
        Recomendaciones:
      </strong><br/>
      ${recs.map(r => `• ${r}`).join('<br/>')}
    </div>` : ''}
  `;
}


function setText(id, val) {
  const el = document.getElementById(id);
  if (el) el.textContent = val;
}
function setPct(id, ratio) {
  const el = document.getElementById(id);
  if (el) el.style.width = Math.min(ratio * 100, 100) + '%';
}
function pct(a, b) {
  return b ? (a / b * 100).toFixed(1) : '0.0';
}
function fmtPct(ratio) {
  return (ratio * 100).toFixed(1) + '%';
}
