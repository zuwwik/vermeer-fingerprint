# Vermeer fingerprint bring-up

Experimental native Linux support for the Goodix optical fingerprint assembly
in Redmi K70 / Poco F6 Pro. **Enrollment and desktop authentication are not
implemented yet.** No PAM or lock-screen configuration is installed.

The kernel resource driver lives in the `fingerprint-vermeer` branch of
`../vermeer-fingerprint-kernel`. It provides exclusive power/reset ownership and
pollable interrupts. Capture and matching belong to the signed `gfvermeer`
trusted application; there is no normal-world SPI imaging driver.

## Verified on stock Android

- Native, statically linked `qtee-probe` connects to compatibility loader UID 122
  and the already loaded 64-bit `gfvermeer`, without vendor libraries.
- Ten repeated connections close correctly; the Android fingerprint service
  remains running.
- The metadata query `(module 1003, command 7)` returns TA `V03.02.07.83` and
  algorithm `v3.02.00.03` through a shared DMA buffer.
- Stock authentication command IDs, sizes, statuses and timings were captured
  for matches and non-matches. Images, templates and auth tokens were excluded.

Android currently runs slot A. The older firmware previously copied from slot B
differs; it must be identified and validated separately. Firmware and private
factory calibration copies are kept outside this repository.

## Build and inspect

Use exported Linux headers containing the upstream QTEE object UAPI:

```sh
make -C ../vermeer-fingerprint-kernel O=output-fp1 ARCH=arm64 \
  headers_install INSTALL_HDR_PATH="$PWD/build/uapi"
make CC=aarch64-linux-gnu-gcc KERNEL_UAPI="$PWD/build/uapi/include" LDFLAGS=-static
```

Run as root:

```sh
./qtee-probe --inspect /dev/tee0
```

`--inspect` registers a client, opens the compatibility loader and connects to
an **already loaded** TA. It sends no fingerprint commands and does not load or
unload firmware. A missing TA produces an error rather than triggering a load.

`--read-version` additionally requests bounded version metadata. The Android
reference backend uses `/dev/smcinvoke`; the Linux backend uses `/dev/tee0`.
Linux hardware tests are still pending. These tools are development probes,
not an authentication service.

Host tests cover both UAPIs, CBOR credential encoding, valid object ID zero,
resource cleanup, missing TAs and rejection of a different TEE implementation:

```sh
make check CC=cc KERNEL_UAPI="$PWD/build/uapi/include"
```

## Remaining integration

Validate Linux QTEE discovery and TA loading, then sensor initialization with
private calibration and separate Linux storage, capture, match/reject,
enrollment and cancellation. Display illumination needs the panel's local-HBM
sequence and calibration; global brightness is insufficient. Enable
libfprint/fprintd and desktop authentication only after those paths work.

## Protocol references

- [Linux QTEE](https://docs.kernel.org/next/tee/qtee.html)
- [Qualcomm MINK IPC](https://github.com/qualcomm/minkipc)
- [Goodix reference port](https://github.com/wrobelda/goodix-fp-spi-linux)

The reference port targets a different sensor/TA profile. Its enrollment
commands and legacy QSEECOM kernel backend are not assumed compatible here.
