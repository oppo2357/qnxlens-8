const $ = (id) => document.getElementById(id);
let samples = null;

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function renderBootSvg(bootPlan) {
  const svg = $('boot-svg');
  const stages = (bootPlan?.stages || []).slice(0, 8);
  const total = Math.max(100, bootPlan?.totalEstimatedMs || 100);
  const colors = {
    microkernel: '#00d2be',
    security: '#10b981',
    logging: '#38bdf8',
    barrier: '#f59e0b',
    network: '#818cf8',
    legacy: '#ef4444',
    debug: '#ef4444',
    service: '#34d399',
    driver: '#60a5fa',
    storage: '#a78bfa',
    command: '#94a3b8',
  };

  let html = '';
  stages.forEach((s, idx) => {
    const y = 14 + idx * 18;
    const x = 190 + (s.startMs / total) * 425;
    const w = Math.max(10, (s.durationMs / total) * 425);
    const fill = colors[s.kind] || '#64748b';
    html += `<text x="10" y="${y + 10}" fill="#cbd5e1" font-size="10" font-family="JetBrains Mono">${esc(s.label.slice(0, 26))}</text>`;
    html += `<rect x="${x.toFixed(1)}" y="${y}" width="${w.toFixed(1)}" height="12" rx="3" fill="${fill}" opacity="0.9" />`;
    html += `<text x="${(x + w + 5).toFixed(1)}" y="${y + 10}" fill="#94a3b8" font-size="9" font-family="JetBrains Mono">${s.durationMs}ms</text>`;
  });
  svg.innerHTML = html || '<text x="16" y="30" fill="#8ea1b8" font-size="11">No startup-script stages parsed.</text>';
}

function renderTraceSvg(trace) {
  const svg = $('trace-svg');
  const timeline = trace.timeline || [];
  if (!timeline.length) {
    svg.innerHTML = '<text x="16" y="30" fill="#8ea1b8" font-size="11">No trace events loaded.</text>';
    return;
  }
  const minT = timeline[0].timeUs;
  const maxT = Math.max(minT + 10, timeline[timeline.length - 1].timeUs);
  const span = maxT - minT;
  const xFor = (t) => 85 + ((t - minT) / span) * 530;

  let html = '';
  // CPU lanes
  html += '<text x="12" y="45" fill="#94a3b8" font-size="10" font-family="JetBrains Mono">CPU 0 (RT)</text>';
  html += '<line x1="85" y1="42" x2="620" y2="42" stroke="#1e2d42" />';
  html += '<text x="12" y="95" fill="#94a3b8" font-size="10" font-family="JetBrains Mono">CPU 1 (RT)</text>';
  html += '<line x1="85" y1="92" x2="620" y2="92" stroke="#1e2d42" />';
  html += '<text x="12" y="148" fill="#fca5a5" font-size="10" font-family="JetBrains Mono">INVERSIONS</text>';
  html += '<line x1="85" y1="145" x2="620" y2="145" stroke="#3b1820" />';

  // Highlight priority inversion spans
  for (const inv of trace.priorityInversions || []) {
    const x1 = xFor(inv.startUs);
    const x2 = xFor(inv.endUs);
    const w = Math.max(8, x2 - x1);
    html += `<rect x="${x1.toFixed(1)}" y="132" width="${w.toFixed(1)}" height="24" rx="4" fill="rgba(239,68,68,0.35)" stroke="#ef4444" stroke-width="1.5" />`;
    html += `<text x="${(x1 + 4).toFixed(1)}" y="147" fill="#fecaca" font-size="9" font-family="JetBrains Mono">${esc(inv.lockId)} (${inv.durationUs}us)</text>`;
  }

  // Event markers on CPU 0 / CPU 1
  for (const ev of timeline) {
    const x = xFor(ev.timeUs);
    const y = ev.cpu === 0 ? 42 : 92;
    const color =
      ev.event === 'MUTEX_BLOCK'
        ? '#ef4444'
        : ev.event === 'MSG_SEND'
          ? '#38bdf8'
          : ev.event === 'MSG_REPLY'
            ? '#00d2be'
            : '#f59e0b';
    html += `<circle cx="${x.toFixed(1)}" cy="${y}" r="4.5" fill="${color}"><title>${esc(ev.process)} (${ev.event} @ ${ev.timeUs}us)</title></circle>`;
  }

  html += `<text x="85" y="180" fill="#64748b" font-size="9" font-family="JetBrains Mono">${minT} us</text>`;
  html += `<text x="565" y="180" fill="#64748b" font-size="9" font-family="JetBrains Mono">${maxT} us</text>`;
  svg.innerHTML = html;
}

async function runIfsAudit() {
  const content = $('input-ifs').value;
  const res = await fetch('/api/audit/ifs', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ content, filename: 'qnx8.build' }),
  }).then((r) => r.json());

  $('ifs-score').textContent = `${res.securityScore} / 100`;
  $('ifs-crit').textContent = `${res.counts.critical} crit / ${res.counts.high} high`;
  $('ifs-arch').textContent = `${res.target.arch}/${res.target.boot}`;
  $('ifs-bootms').textContent = `${res.bootPlan.totalEstimatedMs} ms`;
  const badge = $('ifs-grade-badge');
  badge.textContent = `GRADE ${res.grade}`;
  badge.className = `grade-pill grade-${res.grade.toLowerCase()}`;

  renderBootSvg(res.bootPlan);
  $('ifs-hardened-snippet').textContent = res.hardenedSnippet;

  const list = $('ifs-findings');
  if (!res.findings.length) {
    list.innerHTML =
      '<div class="finding-item sev-ok"><strong>PASS — Zero QNX 8.0 Security or Migration Findings!</strong><div class="finding-fix">Image enforces secpol, uses QNX 8.0 io-sock, drops non-root privileges, and sequences slogger2 cleanly.</div></div>';
  } else {
    list.innerHTML = res.findings
      .map(
        (f) => `<div class="finding-item sev-${esc(f.severity)}">
          <div class="finding-meta">${esc(f.ruleId)} · ${esc(f.severity.toUpperCase())} · Line ${f.line} · ${esc(f.qnxRef)}</div>
          <strong>${esc(f.title)}</strong>
          <div class="finding-fix">Fix: ${esc(f.remediation)}</div>
        </div>`
      )
      .join('');
  }
}

async function runSecpolAudit() {
  const content = $('input-secpol').value;
  const res = await fetch('/api/audit/secpol', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ content, filename: 'policy.secpol' }),
  }).then((r) => r.json());

  $('secpol-score').textContent = `${res.score} / 100`;
  $('secpol-types').textContent = String(res.typeCount);
  $('secpol-rules').textContent = String(res.ruleCount);
  $('secpol-viols').textContent = String(res.findings.length);
  const badge = $('secpol-grade-badge');
  badge.textContent = `GRADE ${res.grade}`;
  badge.className = `grade-pill grade-${res.grade.toLowerCase()}`;

  $('secpol-findings').innerHTML = !res.findings.length
    ? '<div class="finding-item sev-ok"><strong>PASS — Least-Privilege QNX 8.0 Security Policy Verified!</strong></div>'
    : res.findings
        .map(
          (f) => `<div class="finding-item sev-${esc(f.severity)}">
            <div class="finding-meta">${esc(f.ruleId)} · ${esc(f.severity.toUpperCase())} · Line ${f.line}</div>
            <strong>${esc(f.title)}</strong>
            <div class="finding-fix">Fix: ${esc(f.remediation)}</div>
          </div>`
        )
        .join('');
  $('secpol-rules-out').textContent = JSON.stringify(res.rules, null, 2);
}

async function runTraceAnalysis() {
  const content = $('input-trace').value;
  const res = await fetch('/api/analyze/trace', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ content, filename: 'qnx8-trace.csv' }),
  }).then((r) => r.json());

  $('trace-p50').textContent = `${res.ipcStats.p50Us} / ${res.ipcStats.p95Us} µs`;
  $('trace-p99').textContent = `${res.ipcStats.p99Us} / ${res.ipcStats.maxUs} µs`;
  $('trace-inv').textContent = String(res.priorityInversions.length);
  $('trace-span').textContent = `${res.spanUs} µs`;
  $('trace-inv-badge').textContent = `${res.priorityInversions.length} INVERSIONS`;

  renderTraceSvg(res);

  const items = [];
  for (const inv of res.priorityInversions) {
    items.push(`<div class="finding-item sev-${esc(inv.severity)}">
      <div class="finding-meta">PRIORITY INVERSION · ${esc(inv.severity.toUpperCase())} · Lock ${esc(inv.lockId)} · ${inv.durationUs} µs</div>
      <strong>${esc(inv.highProcess)} (prio ${inv.highPriority}) blocked by ${esc(inv.lowProcess)} (prio ${inv.lowPriority})</strong>
      <div class="finding-fix">${esc(inv.remediation)}</div>
    </div>`);
  }
  for (const p of res.apsPartitions) {
    items.push(`<div class="finding-item sev-medium">
      <div class="finding-meta">APS PARTITION · ${esc(p.name)} · ${p.sharePct}% CPU Window (${p.activeUs} µs)</div>
      <strong>Status: ${esc(p.risk.toUpperCase())}</strong>
    </div>`);
  }
  $('trace-findings').innerHTML = items.join('');
}

async function runSlog2Analysis() {
  const content = $('input-slog2').value;
  const res = await fetch('/api/analyze/slog2', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ content, filename: 'slog2info.log' }),
  }).then((r) => r.json());

  $('slog2-total-badge').textContent = `${res.totalLines} LINES`;
  $('slog2-crit').textContent = String(res.counts.critical);
  $('slog2-err').textContent = String(res.counts.error);
  $('slog2-warn').textContent = String(res.counts.warning);
  $('slog2-info').textContent = String(res.counts.info);

  $('slog2-alerts').innerHTML = res.entries
    .map(
      (e) => `<div class="finding-item sev-${esc(e.severity === 'error' ? 'high' : e.severity === 'info' ? 'ok' : e.severity)}">
        <div class="finding-meta">${esc(e.timestamp)} · ${esc(e.process)} · ${esc(e.buffer)} · ${esc(e.severity.toUpperCase())}</div>
        <strong>${esc(e.message)}</strong>
      </div>`
    )
    .join('');
}

async function init() {
  // Tab switching
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.tab-pane').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      $(`pane-${btn.dataset.tab}`).classList.add('active');
    });
  });

  samples = await (await fetch('/api/samples')).json();
  $('input-ifs').value = samples.vulnIfs;
  $('input-secpol').value = samples.vulnSecpol;
  $('input-trace').value = samples.traceCsv;
  $('input-slog2').value = samples.slog2Log;
  $('target-c-code').textContent = samples.targetC;

  $('btn-load-vuln-ifs').addEventListener('click', () => { $('input-ifs').value = samples.vulnIfs; runIfsAudit(); });
  $('btn-load-hard-ifs').addEventListener('click', () => { $('input-ifs').value = samples.hardIfs; runIfsAudit(); });
  $('btn-run-ifs').addEventListener('click', runIfsAudit);

  $('btn-load-vuln-secpol').addEventListener('click', () => { $('input-secpol').value = samples.vulnSecpol; runSecpolAudit(); });
  $('btn-load-hard-secpol').addEventListener('click', () => { $('input-secpol').value = samples.hardSecpol; runSecpolAudit(); });
  $('btn-run-secpol').addEventListener('click', runSecpolAudit);

  $('btn-run-trace').addEventListener('click', runTraceAnalysis);
  $('btn-run-slog2').addEventListener('click', runSlog2Analysis);

  $('btn-export-sarif').addEventListener('click', async () => {
    const res = await fetch('/api/audit/ifs/sarif', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ content: $('input-ifs').value, filename: 'qnx8.build' }),
    });
    const text = await res.text();
    const blob = new Blob([text], { type: 'application/sarif+json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'qnxlens-8-report.sarif';
    a.click();
    URL.revokeObjectURL(url);
  });

  await Promise.all([runIfsAudit(), runSecpolAudit(), runTraceAnalysis(), runSlog2Analysis()]);
}

init();
