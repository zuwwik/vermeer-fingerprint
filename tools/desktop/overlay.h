// SPDX-License-Identifier: MIT
#pragma once
#include <QPointer>
#include <QWindow>
#include <QWaylandClientExtensionTemplate>
#include "qwayland-kde-lockscreen-overlay-v1.h"

/* KDE's native display-only integration; authentication stays in PAM/fprintd. */
class LockscreenOverlay : public QWaylandClientExtensionTemplate<LockscreenOverlay>,
                          public QtWayland::kde_lockscreen_overlay_v1 {
public:
    LockscreenOverlay();
    ~LockscreenOverlay() override;
    void prepare(QWindow *window);
private:
    void allowUnmappedSurface(bool newlyCreated = false);
    QPointer<QWindow> window;
    wl_surface *marked = nullptr;
};
