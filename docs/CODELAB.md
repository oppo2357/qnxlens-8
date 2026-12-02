# QNX 8.0 Codelab: From Zero to Hardened Resource Manager & Trace Debugging on QEMU x86_64

> Interactive web version with live runnable checks: `https://qnxlens-8-262249810904.us-central1.run.app/codelab`

## Learning Objectives
By the end of this 6-step codelab (no physical hardware required), you will be able to:
1. Activate **QNX SDP 8.0** (via free QNX Everywhere) and verify `qcc`, `mkifs`, and `secpolcompile`.
2. Catch real QNX 7.x → 8.0 migration bugs (`io-pkt` → `io-sock`) and production IFS security misconfigurations (`qconn`, `telnetd`, `0777`, missing `secpol`).
3. Build a native **QNX Neutrino 8.0 Resource Manager** (`/dev/qnxlens/telemetry`) using `resmgr_attach()`, `MsgReply()`, `slog2_register()`, `procmgr_ability()`, and `secpol_transition_type()`.
4. Compile a least-privilege **QNX Security Policy (`secpol.bin`)** and boot a hardened QNX 8.0 IFS image in **QEMU x86_64**.
5. Capture instrumented kernel traces with `procnto-smp-instr` + `tracelogger` and pinpoint real-time **Priority Inversions** and `MsgSend`/`MsgReply` IPC tail latency.
6. Enforce QNX 8.0 security & real-time quality gates in GitHub Actions using **SARIF 2.1.0**.

---

## Step 1: Activate QNX SDP 8.0
```bash
source ~/qnx800/qnxsdp-env.sh
qcc -V
which mkifs secpolcompile
```

## Step 2: Audit a Legacy QNX 7.x Buildfile & Migrate to QNX 8.0 `io-sock`
```bash
node bin/qnxlens.mjs audit-ifs samples/vulnerable-qnx8-automotive.build
node bin/qnxlens.mjs audit-ifs samples/hardened-qnx8-qemu.build
```
Compare the vulnerable automotive ECU image (`Grade F`, 5 critical / 4 high findings including `qconn`, `telnetd`, `0777`, and deprecated `io-pkt-v6-hc`) against our hardened QNX 8.0 QEMU reference (`Grade A`, 100/100 using `procnto-smp-instr -P /proc/boot/secpol.bin`, `slogger2 -U 21:21`, `io-sock -m pci -d vtnet`, and `on -T qnxlens_t -u 1000:1000`).

## Step 3: Build the Native QNX 8.0 C11 Resource Manager
Inspect `target-qnx8/src/qnxlens_agent.c` and compile for QEMU `x86_64` (or Raspberry Pi 5 `aarch64le`):
```bash
cd target-qnx8
make ARCH=x86_64
# Optional ARM64 build:
make ARCH=aarch64le
```

## Step 4: Validate & Compile QNX Security Policy (`secpol`)
```bash
node bin/qnxlens.mjs audit-secpol target-qnx8/secpol/qnxlens.secpol
cd target-qnx8 && make secpol && make ifs
```

## Step 5: Boot Hardened QNX 8.0 in QEMU & Capture Kernel Trace
```bash
cd target-qnx8 && make qemu
```
Inside QEMU:
```sh
cat /dev/qnxlens/telemetry
slog2info
tracelogger -s 5 -f /tmp/qnx8.kev
traceprinter -f /tmp/qnx8.kev > /tmp/qnx8-trace.csv
```

## Step 6: Hunt Priority Inversions & Gate CI with SARIF 2.1.0
```bash
node bin/qnxlens.mjs analyze-trace samples/qnx8-priority-inversion-trace.csv
node bin/qnxlens.mjs audit-ifs samples/hardened-qnx8-qemu.build --sarif > qnxlens.sarif
```
Notice how `analyze-trace` pinpoints priority-10 `diag_logger` blocking priority-55 `brake_ctrl` on `MUTEX_CAN_TX` for **330 µs** and recommends `PTHREAD_PRIO_INHERIT` or a non-blocking QNX `MsgSend` resource manager queue.
