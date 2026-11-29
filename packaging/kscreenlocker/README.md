# Fingerprint authentication before opening the password form

The patch targets KDE KScreenLocker 6.8.3. Its initial authentication request
can precede the private PAM worker D-Bus readiness handshake. Retry on readiness
while authentication is requested, without requiring QML keyboard/swipe events.
Cancellation and grace-lock guards are preserved.

Build against the phone’s own Qt/KDE libraries and replace only
`/usr/lib/libexec/kscreenlocker_greet` after backing it up. Keep the existing
PAM worker, libraries, PAM profiles and enrollment data. A build-tree testing
run needs the existing `kscreenlocker_worker` next to the built greeter, since
KLibexec searches the application directory. Run `--testing` in the existing
graphical user’s systemd manager; an SSH/runuser session may correctly be
denied fingerprint verification by polkit. Do not change authorization policy
for testing.

The optical target UI must not call `SimulateUserActivity` on authentication
startup: PowerDevil can start authentication immediately after blanking the
screen. Map the target without waking the display, so it is ready when the
user turns the screen back on. HBM remains gated by actual contact and
presentation feedback.

Phone backups from 2026-11-21 are in
`/var/backups/vermeer-fod-startup-20261121/`. A separate observed failure was
`Open failed with error: Vermeer fingerprint: Out of memory`: the default
32 MiB CMA pool was exhausted. Increasing CMA requires booting with
`cma=256M` or rebuilding with `CONFIG_CMA_SIZE_MBYTES=256`; the readiness
patch alone cannot repair an exhausted CMA pool.
