# Makefile for eBPF programs
# Can be run on x86, ARM or LoongArch machines without Rust environment.

CLANG ?= clang
LLVM_STRIP ?= llvm-strip

# Detect architecture for defines
UNAME_M := $(shell uname -m)
ifeq ($(UNAME_M),x86_64)
	DEFAULT_ARCH := x86
	DEFAULT_ARCH_DEFINE := __TARGET_ARCH_x86
else ifeq ($(UNAME_M),aarch64)
	DEFAULT_ARCH := arm64
	DEFAULT_ARCH_DEFINE := __TARGET_ARCH_arm64
else ifeq ($(UNAME_M),loongarch64)
	DEFAULT_ARCH := loongarch64
	DEFAULT_ARCH_DEFINE := __TARGET_ARCH_loongarch
else
	DEFAULT_ARCH := x86
	DEFAULT_ARCH_DEFINE := __TARGET_ARCH_x86
endif

# Allow manual override: make ARCH=arm64 / make ARCH=loongarch64
ARCH ?= $(DEFAULT_ARCH)
ifeq ($(ARCH),arm64)
	ARCH_DEFINE := __TARGET_ARCH_arm64
	ARCH_DIR := aarch64
else ifeq ($(ARCH),loongarch64)
	ARCH_DEFINE := __TARGET_ARCH_loongarch
	ARCH_DIR := loongarch64
	EXTRA_CFLAGS := -include loongarch_regs.h
else
	ARCH_DEFINE := __TARGET_ARCH_x86
	ARCH_DIR := x86_64
endif

CFLAGS := -target bpf -D$(ARCH_DEFINE) $(EXTRA_CFLAGS) -I. -O2 -g -c

# Output directory: bpf_arch/{x86_64,aarch64,loongarch64}/
# override: make BPF_OUT_DIR=/path/to/other
BPF_OUT_DIR ?= ../../bpf_arch/$(ARCH_DIR)

# Source files - modular version
SOURCES := common_maps.bpf.c file_agent.bpf.c proc_agent.bpf.c net_agent.bpf.c dns_agent.bpf.c dlp_agent.bpf.c
OBJECTS := $(addprefix $(BPF_OUT_DIR)/, $(SOURCES:.c=.o))

.PHONY: all clean help

all: $(OBJECTS)
	@echo "✓ eBPF objects built successfully for $(ARCH) in $(BPF_OUT_DIR)/"

$(BPF_OUT_DIR)/common_maps.bpf.o: common_maps.bpf.c vmlinux.h
	@mkdir -p $(BPF_OUT_DIR)
	@echo "Building BPF: $< -> $@"
	$(CLANG) $(CFLAGS) $< -o $@

$(BPF_OUT_DIR)/file_agent.bpf.o: file_agent.bpf.c vmlinux.h
	@mkdir -p $(BPF_OUT_DIR)
	@echo "Building BPF: $< -> $@"
	$(CLANG) $(CFLAGS) $< -o $@

$(BPF_OUT_DIR)/proc_agent.bpf.o: proc_agent.bpf.c vmlinux.h
	@mkdir -p $(BPF_OUT_DIR)
	@echo "Building BPF: $< -> $@"
	$(CLANG) $(CFLAGS) $< -o $@

$(BPF_OUT_DIR)/net_agent.bpf.o: net_agent.bpf.c vmlinux.h
	@mkdir -p $(BPF_OUT_DIR)
	@echo "Building BPF: $< -> $@"
	$(CLANG) $(CFLAGS) $< -o $@

$(BPF_OUT_DIR)/dns_agent.bpf.o: dns_agent.bpf.c vmlinux.h
	@mkdir -p $(BPF_OUT_DIR)
	@echo "Building BPF: $< -> $@"
	$(CLANG) $(CFLAGS) $< -o $@

$(BPF_OUT_DIR)/dlp_agent.bpf.o: dlp_agent.bpf.c vmlinux.h
	@mkdir -p $(BPF_OUT_DIR)
	@echo "Building BPF: $< -> $@"
	$(CLANG) $(CFLAGS) $< -o $@

clean:
	rm -f $(OBJECTS)
	@echo "✓ Cleaned BPF objects"

help:
	@echo "Usage:"
	@echo "  make             - Build for current architecture ($(UNAME_M))"
	@echo "  make ARCH=x86    - Build for x86_64"
	@echo "  make ARCH=arm64  - Build for ARM64"
	@echo "  make ARCH=loongarch64 - Build for LoongArch64"
	@echo "  make clean       - Remove built objects"
