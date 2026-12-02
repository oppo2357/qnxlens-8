# QNXLens 8.0 — Host-Side QNX Neutrino 8.0 Security, Trace & Real-Time Systems Analyzer

**Live Host Studio (Cloud Run):** `https://qnxlens-8-262249810904.us-central1.run.app`  
**Interactive QNX 8.0 Codelab:** `https://qnxlens-8-262249810904.us-central1.run.app/codelab`

Built for the **QNX Global Hackathon** — targeting:
- **Category:** `Developer Tooling & Host Tools`
- **Bonus Track:** `Best Codelab / Tutorial` (`https://qnxlens-8-262249810904.us-central1.run.app/codelab` & [docs/CODELAB.md](docs/CODELAB.md))

## What Problem QNXLens 8.0 Solves

Shipping production **QNX Neutrino 8.0** images for automotive ECUs, medical robotics, and industrial controllers requires getting four hard things right before flashing hardware:
1. **IFS Bootfile (`.build`) Hardening & QNX 7.x → 8.0 Migration:** Accidentally leaving `qconn` or `telnetd` in production, referencing legacy `io-pkt` instead of QNX 8.0 `io-sock`, forgetting `procnto -P /proc/boot/secpol.bin`, declaring `perms=0777`, or mis-sequencing `slogger2` / `waitfor /dev/socket`.
2. **QNX Security Policy (`secpol`) Least Privilege:** Catching `PROCMGR_AID_ALL`, `PROCMGR_AID_MEM_PHYS` on non-driver domains, and overly broad `allow_attach /dev` mounts before compiling `secpol.bin`.
3. **Real-Time Latency & Priority Inversion Debugging:** Parsing `tracelogger` / `traceprinter` CSV output to compute exact `MsgSend` → `MsgReply` IPC round-trip percentiles (`p50`/`p95`/`p99`/`max` µs), pinpoint Priority Inversion mutex windows (e.g., priority-10 logger blocking priority-55 `brake_ctrl`), and monitor Adaptive Partitioning Scheduler (APS) CPU share.
4. **Hands-On Onboarding:** Providing a real, runnable QNX 8.0 C11 Resource Manager (`target-qnx8/src/qnxlens_agent.c`) + QEMU x86_64 `.build` + `.secpol` + 6-step interactive Codelab.

## Screenshots

![QNXLens 8.0 IFS Bootfile Security & Boot-Time Auditor](docs/screenshots/01-ifs-auditor-live.png)

![QNX 8.0 Kernel Trace Priority Inversion & IPC Latency Inspector](docs/screenshots/02-kernel-trace-inversion.png)

![Interactive 6-Step QNX 8.0 QEMU Codelab](docs/screenshots/03-interactive-qnx8-codelab.png)

## Architecture & Toolchain Support

- **Target RTOS:** QNX Neutrino 8.0 (`QNX SDP 8.0` via QNX Everywhere — `x86_64` on QEMU or `aarch64le` on Raspberry Pi 5)
- **Host Tooling Runtime:** Zero-dependency Node.js 24 ESM (runs on Windows, macOS, and Linux + CI pipelines)
- **Core Modules:**
  - `src/analyzers/ifs-auditor.mjs` — QNX `mkifs` `.build` security/migration auditor, boot critical-path estimator, SARIF 2.1.0 exporter, and auto-hardened IFS generator
  - `src/analyzers/secpol-auditor.mjs` — QNX `secpol` DSL parser & capability least-privilege validator
  - `src/analyzers/trace-analyzer.mjs` — QNX `traceprinter` CSV IPC latency / Priority Inversion detector & `slog2info` log analyzer
  - `bin/qnxlens.mjs` — CI-ready CLI (`audit-ifs`, `audit-secpol`, `analyze-trace`, `analyze-slog2`, `--json`, `--sarif`, `--fail-on-critical`)
  - `target-qnx8/` — Native QNX 8.0 C11 Resource Manager (`/dev/qnxlens/telemetry`) using `resmgr_attach`, `MsgReply`, `slog2_register`, `procmgr_ability`, and `secpol_transition_type` + `Makefile` (`qcc -Vgcc_ntox86_64` / `-Vgcc_ntoaarch64le`) + QEMU launch target
  - `public/` — Live Web Studio (`/`) + Interactive 6-Step QNX 8.0 Codelab (`/codelab`)

## Quickstart (Host CLI & Web Studio)

```bash
# Run automated unit, CLI, SARIF & HTTP API tests (zero dependencies)
npm test

# Audit a vulnerable QNX 8.0 automotive ECU buildfile via CLI
node bin/qnxlens.mjs audit-ifs samples/vulnerable-qnx8-automotive.build

# Export SARIF 2.1.0 for GitHub Code Scanning
node bin/qnxlens.mjs audit-ifs samples/vulnerable-qnx8-automotive.build --sarif > qnxlens.sarif

# Analyze a QNX kernel trace for priority inversions
node bin/qnxlens.mjs analyze-trace samples/qnx8-priority-inversion-trace.csv

# Start the local Host Web Studio + Interactive Codelab on http://localhost:8080
npm start
```

## Building & Running the Native QNX 8.0 Target (QEMU x86_64 or Raspberry Pi 5)

Requires **QNX SDP 8.0** (free for non-commercial use via QNX Everywhere) and **QEMU**:

```bash
source ~/qnx800/qnxsdp-env.sh
cd target-qnx8

# Compile /dev/qnxlens/telemetry resource manager for x86_64 (or ARCH=aarch64le for RPi 5)
make ARCH=x86_64

# Compile secpol.bin & assemble hardened QNX 8.0 IFS image
make secpol
make ifs

# Boot hardened QNX 8.0 image in QEMU x86_64
make qemu
```

Inside the QNX 8.0 QEMU shell:
```sh
cat /dev/qnxlens/telemetry
slog2info
tracelogger -s 5 -f /tmp/qnx8.kev
traceprinter -f /tmp/qnx8.kev > /tmp/qnx8-trace.csv
```

## License

MIT — Copyright (c) 2026 Otofu Dev
