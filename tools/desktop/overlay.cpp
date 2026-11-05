// SPDX-License-Identifier: MIT
#include "overlay.h"
#include <QEvent>
#include <qpa/qplatformwindow_p.h>
LockscreenOverlay::LockscreenOverlay() : QWaylandClientExtensionTemplate(1) {
    initialize();
}
LockscreenOverlay::~LockscreenOverlay() { if (isActive()) destroy(); }
void LockscreenOverlay::prepare(QWindow *value) {
    window = value;
    window->installEventFilter(this);
    window->create();
    auto *native = window->nativeInterface<QNativeInterface::Private::QWaylandWindow>();
    if (!native) return;
    connect(native, &QNativeInterface::Private::QWaylandWindow::surfaceDestroyed,
            this, [this] { marked = nullptr; });
}
bool LockscreenOverlay::eventFilter(QObject *object, QEvent *event) {
    // Qt's surfaceCreated precedes get_xdg_surface/get_toplevel. KWin cannot
    // associate allow() with a window yet at that point. The first expose is
    // delivered after the shell role/configure and before Qt Quick renders.
    if (object == window) {
        // Qt recreates the xdg role on show even when wl_surface survives hide.
        // KWin's permission belongs to that role, so every remap needs allow().
        if (event->type() == QEvent::Hide) marked = nullptr;
        else if (event->type() == QEvent::Expose && window->isExposed()) allowUnmappedSurface();
    }
    return false;
}
void LockscreenOverlay::allowUnmappedSurface() {
    if (!window || !isActive()) return;
    auto *native = window->nativeInterface<QNativeInterface::Private::QWaylandWindow>();
    if (!native || !native->surface() || native->surface() == marked) return;
    allow(native->surface());
    marked = native->surface();
    qInfo("KDE fingerprint illumination surface prepared");
}
