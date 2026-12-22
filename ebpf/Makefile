# Builds the CR Monban eBPF objects. Needs clang 14+, libbpf-dev and bpftool.
CLANG ?= clang
BPFTOOL ?= bpftool
ARCH := $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')
CFLAGS := -O2 -g -Wall -Werror -target bpf -mcpu=v3 -D__TARGET_ARCH_$(ARCH) -Ibpf

OBJS := build/xdp_prefilter.bpf.o build/lsm_guard.bpf.o

all: $(OBJS)

bpf/vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

build/%.bpf.o: bpf/%.bpf.c bpf/common.h bpf/sketch.h bpf/vmlinux.h
	@mkdir -p build
	$(CLANG) $(CFLAGS) -c $< -o $@

# Host test of the sketch math in bpf/sketch.h (no kernel needed)
test: build/sketch_test
	./build/sketch_test

build/sketch_test: tests/sketch_test.c bpf/sketch.h
	@mkdir -p build
	cc -O2 -Wall -Ibpf $< -lm -o $@

clean:
	rm -rf build

.PHONY: all clean test
