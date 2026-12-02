# QNXLens 8.0 — QNX SDP 8.0 Target Build Makefile
# Usage:
#   source ~/qnx800/qnxsdp-env.sh
#   make ARCH=x86_64
#   make ARCH=aarch64le
#   make ifs

ARCH ?= x86_64
QCC := qcc
VARIANT := $(if $(filter aarch64le,$(ARCH)),gcc_ntoaarch64le,gcc_ntox86_64)
CFLAGS := -V$(VARIANT) -O2 -Wall -Wextra -std=c11 -D_QNX_SOURCE
LDFLAGS := -lslog2 -lsecpol
BUILD_DIR := build/$(ARCH)
BIN := $(BUILD_DIR)/qnxlens_agent

.PHONY: all clean ifs secpol qemu

all: $(BIN)

$(BIN): src/qnxlens_agent.c
	@mkdir -p $(BUILD_DIR)
	$(QCC) $(CFLAGS) -o $@ $< $(LDFLAGS)

secpol: secpol/qnxlens.secpol
	@mkdir -p $(BUILD_DIR)
	secpolcompile -o $(BUILD_DIR)/secpol.bin secpol/qnxlens.secpol

ifs: $(BIN) secpol
	mkifs -v qnx8-qemu-x86_64.build $(BUILD_DIR)/qnx8-qnxlens.ifs

qemu: ifs
	qemu-system-x86_64 -m 1G -smp 2 -nographic -serial mon:stdio \
	  -kernel $(BUILD_DIR)/qnx8-qnxlens.ifs \
	  -netdev user,id=net0 -device virtio-net-pci,netdev=net0

clean:
	rm -rf build
