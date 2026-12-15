CLANG ?= clang
CC ?= cc
PKG_CONFIG ?= pkg-config

BPF_CPPFLAGS := -I/usr/include/$(shell gcc -dumpmachine)
BPF_CFLAGS := -O2 -g -target bpf -mcpu=v3 -D__TARGET_ARCH_x86 -Wall -Wextra
USER_CFLAGS := -O2 -g -Wall -Wextra
LIBBPF_CFLAGS := $(shell $(PKG_CONFIG) --cflags libbpf)
LIBBPF_LIBS := $(shell $(PKG_CONFIG) --libs libbpf)
BPF_HEADERS := ratelimit_maps.bpf.h ratelimit_mitigation_maps.bpf.h ratelimit_mitigation_helpers.bpf.h \
		ratelimit_helpers.bpf.h

.PHONY: all benchmark contention-benchmark check test clean

all: ratelimit.bpf.o ratelimit_sketch.bpf.o ratelimit

benchmark: ratelimit.bpf.o ratelimit_sketch.bpf.o ratelimit_bench

contention-benchmark: ratelimit_sketch.bpf.o ratelimit_contention_bench

check: ratelimit.bpf.o ratelimit_sketch.bpf.o ratelimit_sketch_test ratelimit_protpen_table_test
	./ratelimit_sketch_test ./ratelimit_sketch.bpf.o
	./ratelimit_protpen_table_test ./ratelimit.bpf.o

test:
	python3 -m unittest discover -s tests

ratelimit.bpf.o: ratelimit.bpf.c ratelimit.h $(BPF_HEADERS)
	$(CLANG) $(BPF_CPPFLAGS) $(BPF_CFLAGS) -c $< -o $@

ratelimit_sketch.bpf.o: ratelimit.bpf.c ratelimit.h $(BPF_HEADERS)
	$(CLANG) $(BPF_CPPFLAGS) $(BPF_CFLAGS) -DRL_SKETCH_VARIANT -c $< -o $@

ratelimit: ratelimit.c ratelimit_options.c ratelimit_options.h ratelimit.h
	$(CC) $(USER_CFLAGS) $(LIBBPF_CFLAGS) $(filter %.c,$^) -o $@ $(LIBBPF_LIBS)

ratelimit_bench: ratelimit_bench.c ratelimit.h
	$(CC) $(USER_CFLAGS) $(LIBBPF_CFLAGS) $< -o $@ $(LIBBPF_LIBS)

ratelimit_contention_bench: ratelimit_contention_bench.c ratelimit.h
	$(CC) $(USER_CFLAGS) $(LIBBPF_CFLAGS) $< -o $@ $(LIBBPF_LIBS) -pthread

ratelimit_sketch_test: ratelimit_sketch_test.c ratelimit.h
	$(CC) $(USER_CFLAGS) $(LIBBPF_CFLAGS) $< -o $@ $(LIBBPF_LIBS)

ratelimit_protpen_table_test: ratelimit_protpen_table_test.c ratelimit.h
	$(CC) $(USER_CFLAGS) $(LIBBPF_CFLAGS) $< -o $@ $(LIBBPF_LIBS) -pthread

clean:
	rm -f ratelimit.bpf.o ratelimit_sketch.bpf.o ratelimit ratelimit_bench ratelimit_contention_bench ratelimit_sketch_test ratelimit_protpen_table_test
