# Vermeer fingerprint bring-up

Experimental native Linux support for the Goodix optical fingerprint assembly
in Redmi K70 / Poco F6 Pro. Enrollment, matching and desktop authentication are
not working yet. No PAM, lock-screen changes or automatic service are installed.

The intended integration is a Linux kernel resource driver, a native QTEE
backend, libfprint/fprintd, and the desktop. Android HAL code and libraries are
not runtime dependencies. Stock Android traces document the hardware protocol.
The original signed `gfvermeer` trusted application still operates the secure
SPI sensor and proprietary image-processing algorithm.

Firmware, factory calibration, private traces, images and templates are not
included in this repository. Use firmware and calibration from the same phone.
The tested slot-A TA is `V03.02.07.83`, with algorithm `v3.02.00.03`; older slot-B
firmware differs.

## Kernel and live verification

The kernel driver is on the `fingerprint-vermeer` branch of
`../vermeer-fingerprint-kernel`. It provides exclusive supply/reset ownership,
root-only `/dev/goodix_fp`, and pollable interrupts. Closing the device releases
the resources. Native QTEE uses the upstream Linux object UAPI on `/dev/tee0`.

Verified on experimental `7.2.0-sm8550-fp2+`:

- The signed TA loads through compatibility loader service 122. Repeated
  load, initialization and owned shutdown return driver reference counts to zero.
- Detection returns `0,9,224,192`; the last two fields are image dimensions.
  Sensor, algorithm and initialization-finished commands succeed.
- A native, read-only callback service supplies the phone's factory files.
  A complete initialization performs 28 reads, with no permitted file writes.
- The N11 panel's local illumination is visible with a rendered white target.
  Its two-second watchdog and explicit disable were tested. Host tests cover
  the calibrated DSI sequence and transaction failures.
- A capture command returns success and retains its image inside the TA.
  Per-frame processing still returns `1004` (`GF_ERROR_BAD_PARAMS`), including
  with a finger present. A successful capture command does not prove that the
  image is usable or that a fingerprint matches.

The TA image is about 15 MiB. The experimental QCOMTEE branch uses CMA for
buffers above the buddy allocation limit; small buffers keep the existing
allocator. Live tests cover 4 KiB, the 4 MiB boundary and 16 MiB, including
mappings that outlive their file descriptor.

A version query before algorithm initialization can return `1006`
(`GF_ERROR_MEMORY_COPY_FAILED`), because version strings are not populated yet.

## Build

Export kernel headers containing the QTEE and Goodix resource UAPIs:

```sh
make -C ../vermeer-fingerprint-kernel O=output-fp2 ARCH=arm64 \
  headers_install INSTALL_HDR_PATH="$PWD/build/uapi"
make CC=aarch64-linux-gnu-gcc KERNEL_UAPI="$PWD/build/uapi/include" LDFLAGS=-static
```

The optional `calibration-service` also requires upstream libqcomtee and QCBOR,
built for the same target. Tested source revisions:

| Dependency | Revision |
| --- | --- |
| [quic-teec](https://github.com/quic/quic-teec) | `736419e25a2036aac3292a10a93e394a90750ca3` |
| [QCBOR](https://github.com/laurencelundblade/QCBOR) | `d80c5c3f6ed0235993b7f4ca6528ee3c0c5d29d5` |
| [MINK IPC ABI reference](https://github.com/qualcomm/minkipc) | `5e3c6951d13162a262ea65ea8e8351228f092b58` |

MINK IPC is a protocol reference, not an additional linked library. An example
cross build, with these source trees checked out alongside this repository:

```sh
fp_prefix="$PWD/build/native"
cmake -S ../QCBOR -B build/qcbor -DCMAKE_SYSTEM_NAME=Linux \
  -DCMAKE_SYSTEM_PROCESSOR=aarch64 -DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc \
  -DBUILD_SHARED_LIBS=OFF -DCMAKE_INSTALL_PREFIX="$fp_prefix"
cmake --build build/qcbor
cmake --install build/qcbor
cmake -S ../quic-teec -B build/qcomtee -DCMAKE_SYSTEM_NAME=Linux \
  -DCMAKE_SYSTEM_PROCESSOR=aarch64 -DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc \
  -DCMAKE_C_FLAGS="-I$PWD/build/uapi/include" -DBUILD_SHARED_LIBS=OFF \
  -DQCBOR_DIR_HINT="$fp_prefix" -DCMAKE_INSTALL_PREFIX="$fp_prefix"
cmake --build build/qcomtee
cmake --install build/qcomtee
make calibration-service CC=aarch64-linux-gnu-gcc \
  KERNEL_UAPI="$PWD/build/uapi/include" QCOMTEE_PREFIX="$fp_prefix" LDFLAGS=-static
```

## Development probes

All probes require root. Inspection connects to an already loaded TA and fails
if none is present; it never loads firmware:

```sh
./qtee-probe --inspect /dev/tee0
./qtee-probe --read-version /dev/tee0
```

Only these two modes also support the Android reference transport
`/dev/smcinvoke`. Loading and sensor operations require native Linux QTEE:

```sh
./qtee-memory-test /dev/tee0
./qtee-probe --load-and-read-version /dev/tee0 /private/gfvermeer.elf
./qtee-probe --probe-sensor /dev/tee0 /private/gfvermeer.elf
./qtee-probe --initialize-sensor /dev/tee0 /private/gfvermeer.elf
./qtee-probe --initialize-algorithm /dev/tee0 /private/gfvermeer.elf
```

Sensor modes require an enabled board DT node and refuse to reset a sensor
whose TA is already loaded by another client. They load their own TA, acquire
the sensor, and shut down their owned instance before releasing power/reset.

Complete initialization and capture require the factory callback service in a
separate terminal, with private regular-file copies of the factory calibration:

```sh
./calibration-service /private/factory-calibration 60
./qtee-probe --complete-initialization /dev/tee0 /private/gfvermeer.elf
```

The service implements bounded FS (listener 10) and GPFS (listener `0x7000`)
reads using upstream libqcomtee callbacks. It accepts only 16 known factory
filenames, follows no symlinks, and rejects writes, deletion and template access.
This TA uses legacy GPFS read opcode zero and chunks up to 516084 bytes.
Original calibration and derived `BMatrix.so`, `ExtraBMatrix.so`, `HLBMatrix.so`
files were verified separately. The TA currently attempts to delete an extra
matrix cache during initialization; that request is denied.

Optical probes require an awake panel and idle
`/sys/bus/mipi-dsi/devices/ae94000.dsi.0/fingerprint_hbm`. Render
`tools/ui/illumination.qml` as the Wayland desktop user to provide the white
optical target; it is a temporary development window, not an authentication UI.

```sh
./qtee-probe --capture-on-trigger /dev/tee0 /private/gfvermeer.elf
./qtee-probe --analyze-on-trigger /dev/tee0 /private/gfvermeer.elf
```

These modes initialize before printing `capture-ready`. Then render the target,
place a finger, and send the single character `c` on the probe's standard input.
The trigger wait expires after 30 seconds; EOF, invalid input or interruption
cancels the test. An external controller should enforce a whole-process timeout.
The `--capture-once` and `--analyze-once` variants capture immediately after
initialization and are useful for an unobstructed control test.

The configured display profile uses the stock Vermeer fallback value five;
`vendor.panel.display` was also absent in the Android recheck. Configuration is
sent before algorithm initialization. The Android recheck also established
selected-sensor wakeup, exposure level zero, and capture-state reset after
processing; those latest corrections still need live Linux verification.
Capture switches illumination off before per-frame processing. Analysis reports the TA status and fixed processing KPI
metadata; it exports no image or template and writes no enrollment data.

## Host checks

```sh
make check CC=cc KERNEL_UAPI="$PWD/build/uapi/include"
make check-calibration-service CC=cc KERNEL_UAPI="$PWD/build/uapi/include" \
  QCOMTEE_PREFIX=/path/to/installed/libqcomtee/headers
```

Tests cover both transports, signed ELF bounds, object ID zero, CBOR credentials,
command envelopes, Android DMA synchronization, illumination failures,
interruption, trigger cancellation, and cleanup. Factory-file tests exercise
bounds, EOF, traversal, symlinks, FIFO rejection, synthetic handles and write
denial. A callback regression test checks output-only buffers whose incoming
address is NULL. These checks also pass with AddressSanitizer and UBSan.

Remaining work is usable calibrated frame processing, separate Linux enrollment
storage and match/reject, cancellation, and libfprint/fprintd integration.
The existing [Goodix reference port](https://github.com/wrobelda/goodix-fp-spi-linux)
targets another sensor/TA; its commands are not interchangeable with Vermeer.
