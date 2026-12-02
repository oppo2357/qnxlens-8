/**
 * QNXLens 8.0 — Kernel Trace (traceprinter CSV) & slog2 Real-Time Latency Analyzer
 * Detects QNX Neutrino Priority Inversion windows, MsgSend->MsgReceive->MsgReply IPC
 * latency percentiles (p50/p95/p99/max), CPU core utilization, and APS budget risk.
 */

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(2));
}

function parseTimeUs(raw) {
  const s = String(raw || '').trim();
  if (/us$/i.test(s)) return parseFloat(s);
  if (/ms$/i.test(s)) return parseFloat(s) * 1000;
  if (/ns$/i.test(s)) return parseFloat(s) / 1000;
  return parseFloat(s) || 0;
}

/**
 * Parses QNX traceprinter-style CSV:
 * time_us,cpu,pid,tid,process,priority,partition,event,detail
 */
export function analyzeKernelTrace(csvContent, filename = 'qnx8-trace.csv') {
  const lines = String(csvContent || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));

  if (lines.length < 2) {
    return {
      tool: 'qnxlens-trace-analyzer',
      filename,
      eventCount: 0,
      ipcStats: { count: 0, p50Us: 0, p95Us: 0, p99Us: 0, maxUs: 0 },
      priorityInversions: [],
      apsPartitions: [],
      timeline: [],
      cpuDistribution: {},
    };
  }

  const events = [];
  for (let i = 1; i < lines.length; i++) {
    const cols = lines[i].split(',').map((c) => c.trim());
    if (cols.length < 8) continue;
    events.push({
      timeUs: parseTimeUs(cols[0]),
      cpu: Number(cols[1]) || 0,
      pid: Number(cols[2]) || 0,
      tid: Number(cols[3]) || 1,
      process: cols[4] || 'unknown',
      priority: Number(cols[5]) || 10,
      partition: cols[6] || 'System',
      event: cols[7] || 'UNKNOWN',
      detail: cols.slice(8).join(','),
    });
  }
  events.sort((a, b) => a.timeUs - b.timeUs);

  // Track QNX native MsgSend -> MsgReply round-trip IPC latencies
  const pendingSend = new Map();
  const ipcLatencies = [];
  const ipcRecords = [];

  // Track Mutex / Resource Lock ownership for Priority Inversion detection
  const lockOwner = new Map(); // lockId -> { process, priority, acquiredAtUs }
  const blockedHigh = new Map(); // lockId -> { process, priority, blockedAtUs, ownerProcess, ownerPriority }
  const priorityInversions = [];

  const cpuCounts = {};
  const partitionTime = new Map();

  for (let i = 0; i < events.length; i++) {
    const ev = events[i];
    cpuCounts[`CPU${ev.cpu}`] = (cpuCounts[`CPU${ev.cpu}`] || 0) + 1;

    const deltaUs = i + 1 < events.length ? Math.max(1, events[i + 1].timeUs - ev.timeUs) : 5;
    partitionTime.set(ev.partition, (partitionTime.get(ev.partition) || 0) + deltaUs);

    const key = `${ev.pid}:${ev.tid}`;
    if (ev.event === 'MSG_SEND' || ev.event === 'MsgSendv') {
      pendingSend.set(key, ev);
    } else if (ev.event === 'MSG_REPLY' || ev.event === 'MsgReplyv') {
      // Match reply by target pid:tid in detail or fallback to same key
      const targetMatch = ev.detail.match(/client=(\d+:\d+)/);
      const lookupKey = targetMatch ? targetMatch[1] : key;
      const startEv = pendingSend.get(lookupKey);
      if (startEv) {
        const rtt = Math.max(0, ev.timeUs - startEv.timeUs);
        ipcLatencies.push(rtt);
        ipcRecords.push({
          client: startEv.process,
          server: ev.process,
          startUs: startEv.timeUs,
          endUs: ev.timeUs,
          latencyUs: Number(rtt.toFixed(2)),
        });
        pendingSend.delete(lookupKey);
      }
    }

    // Priority Inversion detector (MUTEX_LOCK / MUTEX_BLOCK / MUTEX_UNLOCK)
    const lockMatch = ev.detail.match(/lock=([a-zA-Z0-9_:-]+)/);
    const lockId = lockMatch ? lockMatch[1] : null;
    if (lockId) {
      if (ev.event === 'MUTEX_LOCK') {
        lockOwner.set(lockId, {
          process: ev.process,
          priority: ev.priority,
          acquiredAtUs: ev.timeUs,
        });
      } else if (ev.event === 'MUTEX_BLOCK') {
        const owner = lockOwner.get(lockId);
        if (owner && ev.priority > owner.priority) {
          blockedHigh.set(lockId, {
            lockId,
            highProcess: ev.process,
            highPriority: ev.priority,
            lowProcess: owner.process,
            lowPriority: owner.priority,
            startUs: ev.timeUs,
          });
        }
      } else if (ev.event === 'MUTEX_UNLOCK') {
        const inv = blockedHigh.get(lockId);
        if (inv) {
          const durationUs = Number(Math.max(0, ev.timeUs - inv.startUs).toFixed(2));
          priorityInversions.push({
            ...inv,
            endUs: ev.timeUs,
            durationUs,
            severity: durationUs >= 250 ? 'critical' : durationUs >= 80 ? 'high' : 'medium',
            remediation:
              'Enable QNX priority inheritance mutexes (PTHREAD_PRIO_INHERIT) or convert shared lock to non-blocking QNX MsgSend resource manager queue.',
          });
          blockedHigh.delete(lockId);
        }
        lockOwner.delete(lockId);
      }
    }
  }

  const sortedIpc = [...ipcLatencies].sort((a, b) => a - b);
  const totalSpanUs = events.length > 1 ? Math.max(1, events[events.length - 1].timeUs - events[0].timeUs) : 1;

  const apsPartitions = Array.from(partitionTime.entries()).map(([name, activeUs]) => {
    const sharePct = Number(((activeUs / totalSpanUs) * 100).toFixed(1));
    return {
      name,
      activeUs: Number(activeUs.toFixed(1)),
      sharePct,
      risk: sharePct > 70 && name !== 'System' ? 'budget-saturation' : 'nominal',
    };
  });

  return {
    tool: 'qnxlens-trace-analyzer',
    filename,
    eventCount: events.length,
    spanUs: Number(totalSpanUs.toFixed(2)),
    ipcStats: {
      count: sortedIpc.length,
      p50Us: percentile(sortedIpc, 50),
      p95Us: percentile(sortedIpc, 95),
      p99Us: percentile(sortedIpc, 99),
      maxUs: sortedIpc.length ? Number(sortedIpc[sortedIpc.length - 1].toFixed(2)) : 0,
      samples: ipcRecords.slice(0, 20),
    },
    priorityInversions,
    apsPartitions,
    cpuDistribution: cpuCounts,
    timeline: events.slice(0, 60),
  };
}

/**
 * Parses QNX slog2info text output into structured severity & subsystem telemetry.
 */
export function analyzeSlog2(logContent, filename = 'slog2info.log') {
  const lines = String(logContent || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  const entries = [];
  const counts = { critical: 0, error: 0, warning: 0, info: 0 };

  for (const line of lines) {
    // Typical slog2info line: "Dec 02 15:10:01.124   qnxlens_agent.4102  main  2  [ERROR] ..."
    const m = line.match(/^([A-Z][a-z]{2}\s+\d+\s+\d+:\d+:\d+\.\d+)\s+([^\s]+)\s+([^\s]+)\s+(\d+)\s+(.*)$/);
    if (m) {
      const sevNum = Number(m[4]);
      const severity = sevNum <= 1 ? 'critical' : sevNum === 2 ? 'error' : sevNum <= 4 ? 'warning' : 'info';
      counts[severity] += 1;
      entries.push({ timestamp: m[1], process: m[2], buffer: m[3], code: sevNum, severity, message: m[5] });
    } else {
      const severity = /crit|panic|fatal/i.test(line)
        ? 'critical'
        : /err|fail|denied/i.test(line)
          ? 'error'
          : /warn|timeout|retry/i.test(line)
            ? 'warning'
            : 'info';
      counts[severity] += 1;
      entries.push({ timestamp: '-', process: 'raw', buffer: 'default', code: 5, severity, message: line });
    }
  }

  return {
    tool: 'qnxlens-slog2-analyzer',
    filename,
    totalLines: entries.length,
    counts,
    alerts: entries.filter((e) => e.severity === 'critical' || e.severity === 'error'),
    entries: entries.slice(0, 80),
  };
}
