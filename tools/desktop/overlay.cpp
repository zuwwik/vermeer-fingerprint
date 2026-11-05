// SPDX-License-Identifier: MIT
#include "overlay.h"
#include <qpa/qplatformwindow_p.h>
LockscreenOverlay::LockscreenOverlay() : QWaylandClientExtensionTemplate(1) {
    connect(this, &QWaylandClientExtension::activeChanged, this, [this] {
        if (isActive()) allowUnmappedSurface();
    });
    initialize();
}
LockscreenOverlay::~LockscreenOverlay() { if (isActive()) destroy(); }
void LockscreenOverlay::prepare(QWindow *value) {
    window = value;
    window->create();
    auto *native = window->nativeInterface<QNativeInterface::Private::QWaylandWindow>();
    if (!native) return;
    connect(native, &QNativeInterface::Private::QWaylandWindow::surfaceCreated,
            this, [this] { allowUnmappedSurface(true); });
    connect(native, &QNativeInterface::Private::QWaylandWindow::surfaceDestroyed,
            this, [this] { marked = nullptr; });
    allowUnmappedSurface();
}
void LockscreenOverlay::allowUnmappedSurface(bool newlyCreated) {
    // surfaceCreated is delivered before any buffer can be attached.
    if (!window || !isActive() || (window->isVisible() && !newlyCreated)) return;
    auto *native = window->nativeInterface<QNativeInterface::Private::QWaylandWindow>();
    if (!native || !native->surface() || native->surface() == marked) return;
    allow(native->surface());
    marked = native->surface();
    qInfo("KDE fingerprint illumination surface prepared");
}
