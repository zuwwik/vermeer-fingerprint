# Vermeer fingerprint bring-up

Experimental native Linux support for the Goodix optical fingerprint assembly
in Redmi K70 / Poco F6 Pro. Linux enrollment, template persistence and matching
work in controlled tests. A native libfprint driver, on-demand services and
Qt illumination frontend are installed on the test phone. PAM authentication
and KDE lock-screen authentication pass on the test phone. After correcting
the secure reset/wakeup sequence, three consecutive lock-screen sessions matched
on their first capture. An unregistered finger was rejected, followed by a
successful enrolled-finger match. Long-term reliability remains under test.

The intended integration is a Linux kernel resource driver, a native QTEE
backend, libfprint/fprintd, and the desktop. Android HAL code and libraries are
not runtime dependencies. Stock Android traces document the hardware protocol.
The original signed `gfvermeer` trusted application still operates the secure
SPI sensor and proprietary image-processing algorithm.

Firmware, factory calibration, private traces, images and templates are not
included in this repository. Use firmware and calibration from the same phone.
The tested slot-A TA is `V03.02.07.83`, with algorithm `v3.02.00.03`; older slot-B
firmware differs.

## Source repositories

| Repository | Component |
| --- | --- |
| [vermeer-fingerprint](https://github.com/zuwwik/vermeer-fingerprint) | Native backend, optical target, KDE/PAM integration and tests |
| [vermeer-libfprint](https://github.com/zuwwik/vermeer-libfprint/tree/goodix-qsee) | Native Vermeer driver and illumination interface for libfprint/fprintd |
| [vermeer-qtee-supplicant](https://github.com/zuwwik/vermeer-qtee-supplicant) | Linux QTEE filesystem listener transport |
| [vermeer-mainline: fingerprint-vermeer](https://github.com/zuwwik/vermeer-mainline/tree/fingerprint-vermeer) | Kernel resource driver, board description, QTEE shared memory and panel illumination |

For the relative build paths below, place the repositories next to each other:

```sh
git clone https://github.com/zuwwik/vermeer-fingerprint.git
git clone -b goodix-qsee https://github.com/zuwwik/vermeer-libfprint.git
git clone https://github.com/zuwwik/vermeer-qtee-supplicant.git
git clone -b fingerprint-vermeer https://github.com/zuwwik/vermeer-mainline.git vermeer-fingerprint-kernel
```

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
- An isolated Linux enrollment accepts 15 samples and saves the template.
  The enrolled finger matched after reloading the TA and after a full phone
  reboot. Images and template contents stay inside the signed TA or its private
  sealed-object store; they are not printed or committed.
- Incomplete contact can produce `1141` (not matched / not live finger). A
  150 ms stable-contact trigger then produced five matches in five enrolled-finger
  attempts and five ordinary non-matches with another finger. These are small
  functional samples, not a measured false-accept/false-reject rate.
- Empty-template analysis can return `1004`; that code alone did not establish
  that the earlier captures were unusable.
- Factory calibration must stay immutable during these tests. Allowing the TA
  to regenerate `ExtraBMatrix.so` in a writable copy caused repeated `1011`
  preprocessing failures; restoring read-only factory copies restored samples.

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
processing; these corrections are verified in live Linux tests.
Capture switches illumination off before per-frame processing. Analysis reports the TA status and fixed processing KPI
metadata; it exports no image or template and writes no enrollment data.

## Isolated Linux enrollment

Enrollment is explicitly authorized by Linux root. Only opt-in enrollment modes
set the owned TA instance's hardware-token requirement to zero, before algorithm
initialization. Firmware and Android biometric storage are not modified.
Production enrollment must enforce fprintd's normal authorization policy.

```sh
./qtee-probe --probe-linux-enrollment /dev/tee0 /private/gfvermeer.elf
./qtee-probe --sample-linux-enrollment /dev/tee0 /private/gfvermeer.elf
./qtee-probe --test-linux-enrollment /dev/tee0 /private/gfvermeer.elf
```

The first mode starts and cancels enrollment without capture. The second accepts
one triggered sample. The third collects at most 40 attempts in RAM, then tests
an immediate match. None sends the template-save command. Ordinary incomplete
preprocessing (`1011`) and duplicate-area (`1047`) samples may be retried within
that bound; transport and cleanup failures abort the test.

Persistent tests are separate, explicit modes:

```sh
./qtee-probe --enroll-linux-test /dev/tee0 /private/gfvermeer.elf
./qtee-probe --verify-linux-test /dev/tee0 /private/gfvermeer.elf
```

They require the native QTEE transport in `../vermeer-qtee-supplicant`, with a
private state root and immutable factory-file copies under
`mnt/vendor/persist/goodix/`. During live tests this factory subdirectory is a
read-only bind mount, removed when the test finishes. The remaining state root
is writable only by root. Never use Android's biometric directories as the
state root. These development modes select group `0x564d0001` and namespace
`/vermeer-linux-test/`; this is not a multiuser production layout.

Each sample waits for `c` on stdin and reports the number of samples remaining.
At zero, the persistent mode saves the completed finger identifier and cancels
the enrollment session. A new verification invocation reloads the TA and reads
the saved object. Verification succeeds only if processing succeeds and returns
a nonzero finger identifier. Missing identifiers and failed saves are errors.
No identifiers are accepted merely because capture itself succeeded.

## Native backend library (development)

`include/vermeer-fingerprint.h` exposes an opaque, single-owner native C backend
for libfprint integration. It shares the tested QTEE transport with the probe;
there are no shell commands, Android HAL calls or global signal handlers in the
library. Errors are negative errno or positive Goodix statuses. Enrollment is
root-authorized and opt-in. Caller-selected groups remain inside the separate
filesystem listener state root.

```sh
make libvermeer-fingerprint.so.0 CC=cc KERNEL_UAPI=/path/to/uapi/include
make native-test CC=aarch64-linux-gnu-gcc KERNEL_UAPI=/path/to/uapi/include LDFLAGS=-static
```

The caller must serialize operations, provide a rendered illumination target,
wait for stable physical contact, and enforce authorization and timeouts.
Cancellation is checked between hardware operations; the library switches local
illumination off before returning from a sample. Cancel the operation before
closing; close also cancels, unloads only its owned TA and releases all resources.
A completed enrollment identifier must match the last accepted sample before a
save is permitted. Live native-library initialization and close succeed on fp2.
The `goodixvermeer` libfprint driver uses this library in the system fprintd
service on the test phone.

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

The probes do not install PAM or desktop configuration. Permanent integration
uses the separate components below. Further testing is needed for long-term
reliability and false-accept/false-reject rates.
The existing [Goodix reference port](https://github.com/wrobelda/goodix-fp-spi-linux)
targets another sensor/TA; its commands are not interchangeable with Vermeer.

## Desktop integration in development

The `goodixvermeer` driver in `../vermeer-libfprint` connects the native C backend
to libfprint and unmodified fprintd. Isolated fprintd tests verified a 15-stage
enrollment for the desktop user, a positive `verify-match`, a negative
`verify-no-match`, and cancellation with all sensor/TEE references released.
Listing the saved template also succeeds through the native API. A live deletion
test removed the sole template from a private copy of the Linux sealed-object
store. The original store retained its template, and subsequent PAM
authentication succeeded. This did not remove the desktop user's enrollment.

`tools/desktop` is a Qt session component that renders the optical target.
The idle target is a transparent white ring; pressing it fills the circle white.
It reports stable physical contact only after a rendered frame. `ScanComplete`
resets the fill after processing, including retryable samples. It never accepts
or supplies a fingerprint match or an enrollment authorization result. The
libfprint driver receives those results directly from the signed TA and checks
the identified finger against the caller's libfprint gallery.

The D-Bus illumination endpoint is `/org/vermeer/Fingerprint/Illumination0` on
fprintd's system-bus connection, with interface
`org.vermeer.Fingerprint.Illumination1`. Requests carry an operation generation.
Only users with an active local graphical session may report contact. Stale
presses are rejected; late releases are harmless. Callback tests cover inactive,
remote and missing display sessions, stale generations, release races and
cancellation on a private test bus. The read-only `ActiveGeneration` property
lets a restarted frontend recover a pending request without starting fprintd.

The optional KDE frontend uses the compositor's
[kde-lockscreen-overlay-v1 protocol](https://invent.kde.org/libraries/plasma-wayland-protocols/-/blob/master/src/protocols/kde-lockscreen-overlay-v1.xml).
It displays the target without taking keyboard focus. Geometry is transformed
from the panel's natural portrait coordinates. The Qt Wayland surface wrapper
uses Qt's private native interface and must be rebuilt with the installed Qt
version. Overlay permission must be sent after Qt creates the xdg shell role,
before the first rendered buffer, and again after each hide/show cycle. Live
Wayland traces verify that ordering; the ring is visible on the KDE lock screen.
Builds without this optional integration can provide the unlocked session
target; other compositors need their own lock-screen frontend. An enrolled
finger unlocked KDE through PAM/fprintd in live testing. Some subsequent
sessions originally produced three TA `1141` rejections until reopening the
device. Initialization must prepare the secure sensor driver for reset, pulse
hardware reset, then issue wakeup separately; GPIO reset alone is insufficient.
With that sequence, three consecutive KDE sessions matched on their first
capture, and an unregistered finger was rejected. After use, the local HBM and
sensor supply vote return to zero and both on-demand services stop. These are
functional checks, not long-term reliability or false-accept-rate measurements.

`packaging/` contains the D-Bus permission, on-demand filesystem listener unit,
fprintd configuration and a Nura/Alpine `kde-fingerprint` PAM profile. The latter
uses the distribution's `base-account`, `base-password` and `base-session`
profiles. Installing these files requires a device-specific deployment; do not
copy a PAM profile to an unrelated distribution. Existing password authentication
is a separate profile. On the test phone, the stock password profile is
unchanged and `pamtester kde-fingerprint zuwwiks authenticate acct_mgmt`
succeeded with an enrolled finger. The filesystem listener starts with fprintd
and stops when no longer needed. Cancellation tests return sensor references
and local HBM to zero.

Calibration copies must be mounted read-only in the listener's filesystem
namespace. Enrollment objects belong in a private Linux state directory. Do not
publish firmware, calibration, `/var/lib/fprint` data or sealed TA objects.
