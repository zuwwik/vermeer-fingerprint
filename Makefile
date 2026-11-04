# SPDX-License-Identifier: MIT
CC ?= cc
CFLAGS ?= -O2 -g
CFLAGS += -std=gnu11 -Wall -Wextra -Werror -Wformat=2
# Use exported Linux headers containing the upstream QTEE object UAPI.
ifneq ($(KERNEL_UAPI),)
CPPFLAGS += -I$(KERNEL_UAPI)
endif

.PHONY: all check check-calibration-service clean
all: qtee-probe qtee-memory-test

qtee-probe: tools/qtee-probe.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $< -o $@

qtee-memory-test: tools/qtee-memory-test.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $< -o $@

check: build/test-probe build/test-loader build/test-command build/test-calibration
	./build/test-probe
	./build/test-loader
	./build/test-command
	./build/test-calibration

calibration-service: tools/calibration-service.c tools/calibration-files.h
	@test -n "$(QCOMTEE_PREFIX)" || { echo 'Set QCOMTEE_PREFIX to an upstream libqcomtee/QCBOR installation'; exit 1; }
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -pthread -I$(QCOMTEE_PREFIX)/include $< \
		$(QCOMTEE_PREFIX)/lib/libqcomtee.a $(QCOMTEE_PREFIX)/lib/libqcbor.a -o $@

check-calibration-service: build/test-calibration-callback
	./build/test-calibration-callback

build/test-calibration-callback: tests/test-calibration-callback.c tools/calibration-service.c tools/calibration-files.h
	@test -n "$(QCOMTEE_PREFIX)" || { echo 'Set QCOMTEE_PREFIX to upstream libqcomtee headers'; exit 1; }
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -I$(QCOMTEE_PREFIX)/include \
		-ffunction-sections -fdata-sections $< -Wl,--gc-sections -o $@

build/test-calibration: tests/test-calibration.c tools/calibration-files.h
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) $< -o $@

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
	rm -f qtee-probe qtee-memory-test calibration-service
	rm -rf build
