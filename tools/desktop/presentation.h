// SPDX-License-Identifier: MIT
#pragma once
#include <QWaylandClientExtensionTemplate>
#include <QQuickWindow>
#include <functional>
#include "qwayland-presentation-time.h"

class FramePresentation : public QWaylandClientExtensionTemplate<FramePresentation>,
                          public QtWayland::wp_presentation {
public:
    FramePresentation();
    ~FramePresentation() override;
    bool wait(QQuickWindow *window, std::function<void(bool)> complete);
};
