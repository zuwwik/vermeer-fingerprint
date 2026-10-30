# SPDX-License-Identifier: MIT
CC ?= cc
CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -Werror -Wformat=2
# Use exported Linux headers containing the upstream QTEE object UAPI.
ifneq ($(KERNEL_UAPI),)
CPPFLAGS += -I$(KERNEL_UAPI)
endif

.PHONY: all check clean
all: qtee-probe qtee-memory-test

qtee-probe: tools/qtee-probe.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $< -o $@

qtee-memory-test: tools/qtee-memory-test.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $< -o $@

check: build/test-probe build/test-loader build/test-command
	./build/test-probe
	./build/test-loader
	./build/test-command

build/test-probe: tests/test-probe.c tools/qtee-probe.c
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $< -o $@

build/test-loader: tests/test-loader.c tools/qtee-probe.c
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $< -o $@

build/test-command: tests/test-command.c tools/qtee-probe.c
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $< -o $@

clean:
	rm -f qtee-probe qtee-memory-test
	rm -rf build
