/**
 * QNXLens 8.0 — QNX Security Policy (.secpol) Least-Privilege Validator
 * Parses QNX 8.0 secpol DSL rules (allow, allow_attach, ability, channel, path_type)
 * and builds an auditable capability graph + violation report.
 */

export function auditSecpol(content, filename = 'qnxlens.secpol') {
  const lines = String(content || '').split(/\r?\n/);
  const types = new Set();
  const rules = [];
  const findings = [];

  lines.forEach((raw, idx) => {
    const lineNo = idx + 1;
    const stripped = raw.replace(/#.*$/, '').trim();
    if (!stripped) return;

    const abilityMatch = stripped.match(/^allow\s+([a-zA-Z0-9_]+)\s+ability\s+(.+);?$/);
    const attachMatch = stripped.match(/^allow_attach\s+([a-zA-Z0-9_]+)\s+([^\s;]+);?$/);
    const channelMatch = stripped.match(/^allow_channel\s+([a-zA-Z0-9_]+)\s+([a-zA-Z0-9_]+);?$/);
    const genericAllow = stripped.match(/^allow\s+([a-zA-Z0-9_]+)\s+([a-zA-Z0-9_]+):([a-zA-Z0-9_]+)\s+(.+);?$/);

    if (abilityMatch) {
      const [, subject, rawAbilities] = abilityMatch;
      types.add(subject);
      const abilities = rawAbilities.replace(/;$/, '').trim().split(/\s+/);
      rules.push({ line: lineNo, kind: 'ability', subject, abilities });

      if (abilities.some((a) => /PROCMGR_AID_(ALL|ROOT|SETUID|ABLE_PRIV)/i.test(a) || a === '*')) {
        findings.push({
          ruleId: 'QNX-SECPOL-001',
          severity: 'critical',
          line: lineNo,
          title: `Overly broad privilege granted to type "${subject}"`,
          evidence: stripped,
          remediation:
            'Replace wildcard/root abilities with minimal scoped abilities (e.g., PROCMGR_AID_PATHSPACE, PROCMGR_AID_PUBLIC_CHANNEL).',
        });
      }
      if (abilities.some((a) => /PROCMGR_AID_MEM_PHYS|PROCMGR_AID_IO/i.test(a)) && !/drv|io|hal|bsp/i.test(subject)) {
        findings.push({
          ruleId: 'QNX-SECPOL-002',
          severity: 'high',
          line: lineNo,
          title: `Non-driver type "${subject}" holds physical memory or hardware I/O ability`,
          evidence: stripped,
          remediation: 'Isolate hardware/DMA access into a dedicated driver type and expose a bounded Resource Manager IPC channel.',
        });
      }
    } else if (attachMatch) {
      const [, subject, mountPath] = attachMatch;
      types.add(subject);
      rules.push({ line: lineNo, kind: 'attach', subject, target: mountPath });
      if (mountPath === '/' || mountPath === '/dev' || mountPath === '/dev/') {
        findings.push({
          ruleId: 'QNX-SECPOL-003',
          severity: 'critical',
          line: lineNo,
          title: `Broad namespace mount "${mountPath}" allowed for "${subject}"`,
          evidence: stripped,
          remediation: 'Scope allow_attach to a specific leaf prefix such as /dev/qnxlens/telemetry.',
        });
      }
    } else if (channelMatch) {
      const [, client, server] = channelMatch;
      types.add(client);
      types.add(server);
      rules.push({ line: lineNo, kind: 'channel', subject: client, target: server });
    } else if (genericAllow) {
      const [, subject, target, cls, perms] = genericAllow;
      types.add(subject);
      types.add(target);
      rules.push({ line: lineNo, kind: 'allow', subject, target, cls, perms: perms.replace(/;$/, '') });
      if (perms.includes('*')) {
        findings.push({
          ruleId: 'QNX-SECPOL-004',
          severity: 'high',
          line: lineNo,
          title: `Wildcard permission on "${subject} -> ${target}:${cls}"`,
          evidence: stripped,
          remediation: 'Enumerate explicit read/write/ioctl operations instead of wildcard (*).',
        });
      }
    }
  });

  if (rules.length === 0) {
    findings.push({
      ruleId: 'QNX-SECPOL-005',
      severity: 'medium',
      line: 1,
      title: 'No valid QNX secpol rules parsed',
      evidence: '(empty or unrecognized policy)',
      remediation: 'Define at least one secpol type with allow / allow_attach / allow_channel rules.',
    });
  }

  const penalty = findings.reduce(
    (acc, f) => acc + (f.severity === 'critical' ? 30 : f.severity === 'high' ? 18 : 10),
    0
  );
  const score = Math.max(0, 100 - penalty);

  return {
    tool: 'qnxlens-secpol-auditor',
    filename,
    score,
    grade: score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 50 ? 'C' : 'F',
    typeCount: types.size,
    types: Array.from(types),
    ruleCount: rules.length,
    rules,
    findings,
  };
}
