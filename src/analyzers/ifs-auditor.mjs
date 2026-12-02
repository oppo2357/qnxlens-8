/**
 * QNXLens 8.0 — IFS Bootfile (.build) Security, Migration & Boot-Time Auditor
 * Parses QNX Neutrino 8.0 mkifs buildfiles and produces structured findings,
 * boot-stage critical path graphs, SARIF 2.1.0 output, and hardened diffs.
 */

const SEVERITY_WEIGHT = { critical: 28, high: 18, medium: 10, low: 5, info: 0 };

function extractStartupScript(lines) {
  const scriptLines = [];
  let inScript = false;
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!inScript && /^\[\+script\]/.test(trimmed)) {
      inScript = true;
      continue;
    }
    if (inScript) {
      if (trimmed === '}') {
        inScript = false;
        continue;
      }
      if (trimmed.startsWith('startup-script') && trimmed.includes('{')) continue;
      if (trimmed && !trimmed.startsWith('#')) {
        scriptLines.push({ line: i + 1, text: trimmed });
      }
    }
  }
  return scriptLines;
}

function parseVirtualTarget(text) {
  const m = text.match(/\[virtual=([a-zA-Z0-9_]+),([a-zA-Z0-9_-]+)/);
  return m ? { arch: m[1], boot: m[2] } : { arch: 'unknown', boot: 'unknown' };
}

function estimateBootStages(scriptLines) {
  const stages = [];
  let cursorMs = 0;
  for (const item of scriptLines) {
    const t = item.text;
    const isBg = t.endsWith('&');
    let kind = 'command';
    let durationMs = 18;
    let label = t.split(/\s+/)[0];

    if (/^procnto/i.test(t)) {
      kind = 'microkernel';
      durationMs = 45;
      label = 'procnto microkernel init';
    } else if (/^slogger2/.test(t)) {
      kind = 'logging';
      durationMs = 22;
      label = 'slogger2 structured logger';
    } else if (/^secpol/i.test(t)) {
      kind = 'security';
      durationMs = 16;
      label = 'secpol security policy load';
    } else if (/^waitfor\s+/.test(t)) {
      kind = 'barrier';
      const target = t.replace(/^waitfor\s+/, '').trim();
      durationMs = 65;
      label = `waitfor ${target}`;
    } else if (/^io-sock/.test(t)) {
      kind = 'network';
      durationMs = 85;
      label = 'io-sock QNX 8.0 network stack';
    } else if (/^io-pkt/.test(t)) {
      kind = 'legacy';
      durationMs = 110;
      label = 'io-pkt (LEGACY QNX 7.x)';
    } else if (/^devb-/.test(t)) {
      kind = 'storage';
      durationMs = 95;
      label = `${label} block driver`;
    } else if (/^devc-/.test(t)) {
      kind = 'driver';
      durationMs = 24;
      label = `${label} char driver`;
    } else if (/^qconn/.test(t)) {
      kind = 'debug';
      durationMs = 30;
      label = 'qconn remote debug daemon';
    } else if (/^on\s+/.test(t)) {
      kind = 'service';
      durationMs = 28;
      label = t.slice(0, 48);
    }

    const startMs = cursorMs;
    const endMs = startMs + durationMs;
    stages.push({
      line: item.line,
      label,
      kind,
      background: isBg,
      startMs,
      durationMs,
      endMs,
      raw: t,
    });
    // Background daemons overlap with subsequent launches until the next waitfor barrier
    cursorMs = isBg ? cursorMs + 10 : endMs;
  }
  const totalEstimatedMs = stages.reduce((max, s) => Math.max(max, s.endMs), 0);
  return { stages, totalEstimatedMs };
}

export function auditIfsBuildfile(content, filename = 'qnx8.build') {
  const text = String(content || '');
  const lines = text.split(/\r?\n/);
  const target = parseVirtualTarget(text);
  const scriptLines = extractStartupScript(lines);
  const findings = [];

  const pushFinding = (ruleId, severity, title, line, evidence, remediation, qnxRef) => {
    findings.push({ ruleId, severity, title, line, evidence, remediation, qnxRef });
  };

  // 1. QNX-IFS-001: qconn exposed in production bootfile
  lines.forEach((l, idx) => {
    const tr = l.trim();
    if (!tr.startsWith('#') && /\bqconn\b/.test(tr)) {
      pushFinding(
        'QNX-IFS-001',
        'critical',
        'Remote debug daemon (qconn) enabled in IFS image',
        idx + 1,
        tr,
        'Remove qconn from production IFS images or gate it behind a separate dev-only buildfile with secpol isolation.',
        'QNX 8.0 Hardening Guide: Disable qconn in Production'
      );
    }
  });

  // 2. QNX-IFS-002: Missing QNX Security Policy (-P secpol or secpol load)
  const hasSecpol = /secpol(\.bin|\b)|procnto[^\n]*-P\b/.test(text);
  if (!hasSecpol) {
    pushFinding(
      'QNX-IFS-002',
      'high',
      'No QNX Security Policy (secpol) configured on procnto',
      1,
      'Missing secpol.bin / procnto -P flag',
      'Compile a least-privilege policy with secpolcompile and load it via procnto-smp-instr -P /proc/boot/secpol.bin (or secpol -p).',
      'QNX 8.0 Security Policies (secpol)'
    );
  }

  // 3. QNX-IFS-003: Legacy QNX 7.x io-pkt instead of QNX 8.0 io-sock
  lines.forEach((l, idx) => {
    const tr = l.trim();
    if (!tr.startsWith('#') && /\bio-pkt(-v4|-v6|-v6-hc)?\b/.test(tr)) {
      pushFinding(
        'QNX-IFS-003',
        'high',
        'Deprecated QNX 7.x networking stack (io-pkt) referenced in QNX 8.0 build',
        idx + 1,
        tr,
        'Migrate to QNX 8.0 native FreeBSD-derived io-sock with devs-* / mods-* drivers (e.g. io-sock -m pci -d vtnet).',
        'QNX 8.0 Migration Guide: io-pkt to io-sock'
      );
    }
  });

  // 4. QNX-IFS-004: World-writable or overly permissive file attributes
  lines.forEach((l, idx) => {
    const tr = l.trim();
    if (!tr.startsWith('#') && /perms\s*=\s*0?(777|666|0777|0666)\b/.test(tr)) {
      pushFinding(
        'QNX-IFS-004',
        'critical',
        'World-writable permissions (0777/0666) declared in IFS attribute block',
        idx + 1,
        tr,
        'Restrict executable permissions to perms=0555 (read+exec) or perms=0755 and data files to perms=0444/0640.',
        'QNX 8.0 mkifs File Attributes & Least Privilege'
      );
    }
  });

  // 5. QNX-IFS-005: Unprivileged application daemons launched as root without `on -u` / `-T`
  scriptLines.forEach((item) => {
    const t = item.text;
    if (
      !/^(waitfor|reopen|display_msg|echo)\b/.test(t) &&
      /(\/proc\/boot\/|\/usr\/bin\/)?(qnxlens|telemetry|sensor|app_|httpd|sshd|mqtt|can_bridge)/.test(t) &&
      !/\bon\s+[^\n]*(-u\s+\d+|-T\s+\w+)/.test(t)
    ) {
      pushFinding(
        'QNX-IFS-005',
        'high',
        'Application service launched as uid=0 without secpol type (-T) or non-root user (-u)',
        item.line,
        t,
        'Launch application services via `on -T <secpol_type> -u <uid>:<gid> <binary>` so they never inherit root capabilities.',
        'QNX 8.0 Process Manager Abilities & on Utility'
      );
    }
  });

  // 6. QNX-IFS-006: slogger2 missing or started after drivers
  const sloggerIdx = scriptLines.findIndex((s) => /^slogger2\b/.test(s.text));
  const firstDriverIdx = scriptLines.findIndex((s) => /^(dev[bc]-|io-sock|io-pkt)/.test(s.text));
  if (sloggerIdx === -1) {
    pushFinding(
      'QNX-IFS-006',
      'medium',
      'Structured logger (slogger2) missing from startup-script',
      1,
      'No slogger2 invocation found',
      'Start `slogger2 -U 21:21 &` and `waitfor /dev/slog2` before launching drivers so early boot telemetry is never dropped.',
      'QNX 8.0 System Logging (slogger2)'
    );
  } else if (firstDriverIdx !== -1 && sloggerIdx > firstDriverIdx) {
    pushFinding(
      'QNX-IFS-006',
      'medium',
      'slogger2 launched after hardware drivers (early boot logs lost)',
      scriptLines[sloggerIdx].line,
      scriptLines[sloggerIdx].text,
      'Move `slogger2` ahead of devc-/devb-/io-sock drivers and add `waitfor /dev/slog2`.',
      'QNX 8.0 Boot Sequencing Best Practices'
    );
  }

  // 7. QNX-IFS-007: Missing waitfor barrier after background io-sock / devb- launch
  const hasIoSockBg = scriptLines.some((s) => /^io-sock\b.*&$/.test(s.text));
  const hasSocketWait = scriptLines.some((s) => /waitfor\s+\/dev\/socket/.test(s.text));
  if (hasIoSockBg && !hasSocketWait) {
    const l = scriptLines.find((s) => /^io-sock\b/.test(s.text))?.line || 1;
    pushFinding(
      'QNX-IFS-007',
      'medium',
      'Background io-sock missing `waitfor /dev/socket` readiness barrier',
      l,
      'io-sock launched asynchronously without waitfor /dev/socket',
      'Add `waitfor /dev/socket 5` before invoking ifconfig/dhcpcd or network-dependent resource managers.',
      'QNX 8.0 io-sock Startup Synchronization'
    );
  }

  // 8. QNX-IFS-008: Uninstrumented kernel check (informational)
  const usesInstrKernel = /procnto-smp-instr/.test(text);
  const usesPlainKernel = /procnto-smp(?!-instr)/.test(text);
  if (usesPlainKernel && !usesInstrKernel) {
    pushFinding(
      'QNX-IFS-008',
      'info',
      'Non-instrumented microkernel (procnto-smp) detected',
      1,
      'procnto-smp (tracelogger .kev capture unavailable)',
      'Use `procnto-smp-instr` in profiling builds to capture microsecond kernel traces with `tracelogger`.',
      'QNX 8.0 System Analysis Toolkit (tracelogger)'
    );
  }

  // 9. QNX-IFS-009: Plaintext / unsafe telnetd or root shell on network
  lines.forEach((l, idx) => {
    const tr = l.trim();
    if (!tr.startsWith('#') && /\b(telnetd|inetd)\b/.test(tr)) {
      pushFinding(
        'QNX-IFS-009',
        'critical',
        'Cleartext network daemon (telnetd/inetd) included in IFS',
        idx + 1,
        tr,
        'Remove telnetd/inetd immediately and use authenticated SSH (only in service mode) or serial console with restricted abilities.',
        'QNX 8.0 Network Surface Minimization'
      );
    }
  });

  const penalty = findings.reduce((acc, f) => acc + (SEVERITY_WEIGHT[f.severity] || 0), 0);
  const securityScore = Math.max(0, 100 - penalty);
  const grade =
    securityScore >= 90 ? 'A' : securityScore >= 75 ? 'B' : securityScore >= 55 ? 'C' : securityScore >= 35 ? 'D' : 'F';

  const bootPlan = estimateBootStages(scriptLines);

  // Build hardened recommendation snippet
  const hardenedSnippet = [
    `# QNXLens 8.0 Auto-Hardened QNX 8.0 IFS Fragment (${target.arch})`,
    '[+script] startup-script = {',
    '    procnto-smp-instr -P /proc/boot/secpol.bin',
    '    slogger2 -U 21:21 &',
    '    waitfor /dev/slog2 4',
    '    devc-ser8250 -e -b115200 &',
    '    waitfor /dev/ser1 4',
    '    io-sock -m pci -d vtnet &',
    '    waitfor /dev/socket 5',
    '    on -T qnxlens_t -u 1000:1000 /proc/boot/qnxlens_agent &',
    '    waitfor /dev/qnxlens/telemetry 4',
    '}',
  ].join('\n');

  return {
    tool: 'qnxlens-ifs-auditor',
    filename,
    target,
    securityScore,
    grade,
    counts: {
      critical: findings.filter((f) => f.severity === 'critical').length,
      high: findings.filter((f) => f.severity === 'high').length,
      medium: findings.filter((f) => f.severity === 'medium').length,
      low: findings.filter((f) => f.severity === 'low').length,
      info: findings.filter((f) => f.severity === 'info').length,
    },
    findings,
    bootPlan,
    hardenedSnippet,
  };
}

export function toSarifReport(auditResult) {
  const levelMap = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'QNXLens 8.0',
            informationUri: 'https://github.com/oppo2357/qnxlens-8',
            version: '1.0.0',
          },
        },
        results: auditResult.findings.map((f) => ({
          ruleId: f.ruleId,
          level: levelMap[f.severity] || 'warning',
          message: { text: `${f.title} — ${f.remediation}` },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: auditResult.filename },
                region: { startLine: Math.max(1, f.line || 1) },
              },
            },
          ],
        })),
      },
    ],
  };
}
