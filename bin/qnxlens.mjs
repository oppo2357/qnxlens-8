#!/usr/bin/env node
import fs from 'node:fs/promises';
import path from 'node:path';
import { auditIfsBuildfile, toSarifReport } from '../src/analyzers/ifs-auditor.mjs';
import { auditSecpol } from '../src/analyzers/secpol-auditor.mjs';
import { analyzeKernelTrace, analyzeSlog2 } from '../src/analyzers/trace-analyzer.mjs';

const [, , cmd, targetPath, ...flags] = process.argv;

function printHelp() {
  console.log(`QNXLens 8.0 — Host-Side QNX Neutrino 8.0 Systems Analyzer CLI

Usage:
  qnxlens audit-ifs <file.build> [--json | --sarif] [--fail-on-critical]
  qnxlens audit-secpol <file.secpol> [--json]
  qnxlens analyze-trace <traceprinter.csv> [--json]
  qnxlens analyze-slog2 <slog2info.log> [--json]
`);
}

async function main() {
  if (!cmd || cmd === '--help' || cmd === '-h' || !targetPath) {
    printHelp();
    process.exit(cmd ? 0 : 1);
  }

  const content = await fs.readFile(path.resolve(targetPath), 'utf8');
  const baseName = path.basename(targetPath);
  const asJson = flags.includes('--json');
  const asSarif = flags.includes('--sarif');
  const failOnCritical = flags.includes('--fail-on-critical');

  if (cmd === 'audit-ifs') {
    const res = auditIfsBuildfile(content, baseName);
    if (asSarif) {
      console.log(JSON.stringify(toSarifReport(res), null, 2));
    } else if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`\n[QNXLens 8.0] IFS Audit: ${baseName} (${res.target.arch}/${res.target.boot})`);
      console.log(`Security Score: ${res.securityScore}/100 (Grade ${res.grade}) | Est. Cold Boot: ${res.bootPlan.totalEstimatedMs}ms`);
      console.log(`Findings: ${res.counts.critical} critical, ${res.counts.high} high, ${res.counts.medium} medium, ${res.counts.info} info\n`);
      for (const f of res.findings) {
        console.log(`  [${f.severity.toUpperCase()}] ${f.ruleId} (line ${f.line}): ${f.title}`);
        console.log(`      Fix: ${f.remediation}`);
      }
    }
    if (failOnCritical && res.counts.critical > 0) process.exit(2);
    return;
  }

  if (cmd === 'audit-secpol') {
    const res = auditSecpol(content, baseName);
    console.log(asJson ? JSON.stringify(res, null, 2) : `[QNXLens 8.0] secpol Audit: ${baseName} -> Score ${res.score}/100 (Grade ${res.grade}), ${res.typeCount} types, ${res.findings.length} findings`);
    if (failOnCritical && res.findings.some((f) => f.severity === 'critical')) process.exit(2);
    return;
  }

  if (cmd === 'analyze-trace') {
    const res = analyzeKernelTrace(content, baseName);
    console.log(asJson ? JSON.stringify(res, null, 2) : `[QNXLens 8.0] Kernel Trace: ${baseName} -> ${res.eventCount} events, IPC p99=${res.ipcStats.p99Us}us, Priority Inversions=${res.priorityInversions.length}`);
    if (failOnCritical && res.priorityInversions.some((p) => p.severity === 'critical')) process.exit(2);
    return;
  }

  if (cmd === 'analyze-slog2') {
    const res = analyzeSlog2(content, baseName);
    console.log(asJson ? JSON.stringify(res, null, 2) : `[QNXLens 8.0] slog2 Audit: ${baseName} -> ${res.totalLines} lines, ${res.counts.critical} critical, ${res.counts.error} error`);
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(1);
}

main().catch((err) => {
  console.error(`[QNXLens Error] ${err.message}`);
  process.exit(1);
});
