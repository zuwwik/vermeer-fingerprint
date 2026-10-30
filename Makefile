# SPDX-License-Identifier: MIT
CC ?= cc
CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -Werror -Wformat=2
# Use Linux headers with the upstream QTEE object UAPI (Linux 6.17 or newer).
ifneq ($(KERNEL_UAPI),)
CPPFLAGS += -I$(KERNEL_UAPI)
endif

.PHONY: all check clean
all: qtee-probe

qtee-probe: tools/qtee-probe.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $< -o $@

check: build/test-probe
	./build/test-probe

build/test-probe: tests/test-probe.c tools/qtee-probe.c
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $< -o $@

clean:
	rm -f qtee-probe
	rm -rf build
