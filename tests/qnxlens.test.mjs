import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { auditIfsBuildfile, toSarifReport } from '../src/analyzers/ifs-auditor.mjs';
import { auditSecpol } from '../src/analyzers/secpol-auditor.mjs';
import { analyzeKernelTrace, analyzeSlog2 } from '../src/analyzers/trace-analyzer.mjs';
import { createQnxLensServer } from '../src/server.mjs';

const ROOT = path.resolve(import.meta.dirname, '..');

test('1. IFS Auditor catches real QNX 8.0 security & migration issues vs hardened Grade A reference', async () => {
  const vuln = await fs.readFile(path.join(ROOT, 'samples', 'vulnerable-qnx8-automotive.build'), 'utf8');
  const hard = await fs.readFile(path.join(ROOT, 'samples', 'hardened-qnx8-qemu.build'), 'utf8');

  const vRes = auditIfsBuildfile(vuln, 'vulnerable.build');
  assert.ok(vRes.counts.critical >= 3, 'Expected qconn, telnetd, and 0777 critical findings');
  assert.ok(vRes.findings.some((f) => f.ruleId === 'QNX-IFS-003'), 'Expected legacy io-pkt finding');
  assert.equal(vRes.grade, 'F');

  const hRes = auditIfsBuildfile(hard, 'hardened.build');
  assert.equal(hRes.counts.critical, 0);
  assert.equal(hRes.counts.high, 0);
  assert.equal(hRes.grade, 'A');
  assert.equal(hRes.securityScore, 100);

  const sarif = toSarifReport(vRes);
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results.length, vRes.findings.length);
});

test('2. Security Policy (secpol) Auditor catches root wildcards and validates hardened policy', async () => {
  const vuln = await fs.readFile(path.join(ROOT, 'samples', 'vulnerable.secpol'), 'utf8');
  const hard = await fs.readFile(path.join(ROOT, 'samples', 'hardened.secpol'), 'utf8');

  const vRes = auditSecpol(vuln, 'vulnerable.secpol');
  assert.ok(vRes.findings.some((f) => f.ruleId === 'QNX-SECPOL-001'));
  assert.ok(vRes.findings.some((f) => f.ruleId === 'QNX-SECPOL-003'));
  assert.equal(vRes.grade, 'F');

  const hRes = auditSecpol(hard, 'hardened.secpol');
  assert.equal(hRes.findings.length, 0);
  assert.equal(hRes.grade, 'A');
  assert.ok(hRes.types.includes('qnxlens_t'));
});

test('3. Kernel Trace Analyzer detects Priority Inversion windows & MsgSend/MsgReply IPC latency', async () => {
  const csv = await fs.readFile(path.join(ROOT, 'samples', 'qnx8-priority-inversion-trace.csv'), 'utf8');
  const res = analyzeKernelTrace(csv, 'trace.csv');

  assert.equal(res.ipcStats.count, 6);
  assert.ok(res.ipcStats.p99Us > 0 && res.ipcStats.maxUs >= 42);
  assert.equal(res.priorityInversions.length, 2);
  assert.equal(res.priorityInversions[0].lockId, 'MUTEX_CAN_TX');
  assert.equal(res.priorityInversions[0].durationUs, 330);
  assert.equal(res.priorityInversions[0].severity, 'critical');
});

test('4. slog2info Log Analyzer classifies QNX severity levels cleanly', async () => {
  const log = await fs.readFile(path.join(ROOT, 'samples', 'slog2info-boot.txt'), 'utf8');
  const res = analyzeSlog2(log, 'slog2info-boot.log');
  assert.equal(res.totalLines, 7);
  assert.equal(res.counts.critical, 1);
  assert.equal(res.counts.error, 1);
  assert.equal(res.alerts.length, 2);
});

test('5. CLI binary exits non-zero on critical findings with --fail-on-critical & outputs SARIF', () => {
  const cli = path.join(ROOT, 'bin', 'qnxlens.mjs');
  const vulnPath = path.join(ROOT, 'samples', 'vulnerable-qnx8-automotive.build');

  const sarifOut = execFileSync(process.execPath, [cli, 'audit-ifs', vulnPath, '--sarif'], { encoding: 'utf8' });
  const parsed = JSON.parse(sarifOut);
  assert.equal(parsed.version, '2.1.0');

  assert.throws(() => {
    execFileSync(process.execPath, [cli, 'audit-ifs', vulnPath, '--fail-on-critical'], { stdio: 'pipe' });
  });
});

test('6. Live HTTP API serves /api/health, /api/samples, /api/audit/*, /api/analyze/* and /codelab', async () => {
  const server = createQnxLensServer();
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    const health = await (await fetch(`${base}/api/health`)).json();
    assert.equal(health.status, 'ok');

    const samples = await (await fetch(`${base}/api/samples`)).json();
    assert.ok(samples.vulnIfs.includes('io-pkt'));

    const ifsAudit = await (
      await fetch(`${base}/api/audit/ifs`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content: samples.vulnIfs, filename: 'ecu.build' }),
      })
    ).json();
    assert.equal(ifsAudit.grade, 'F');

    const traceAudit = await (
      await fetch(`${base}/api/analyze/trace`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content: samples.traceCsv }),
      })
    ).json();
    assert.equal(traceAudit.priorityInversions.length, 2);

    const codelabRes = await fetch(`${base}/codelab`);
    assert.equal(codelabRes.status, 200);
  } finally {
    await new Promise((r) => server.close(r));
  }
});
