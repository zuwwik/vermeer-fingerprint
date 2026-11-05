// SPDX-License-Identifier: MIT
#include "presentation.h"
#include <QTimer>
#include <QLoggingCategory>
#include <qpa/qplatformwindow_p.h>
#include <wayland-client-core.h>
#include <utility>

Q_LOGGING_CATEGORY(fodFrameLog, "vermeer.fingerprint.frame", QtWarningMsg)

namespace {
class Feedback : public QObject, public QtWayland::wp_presentation_feedback {
public:
    Feedback(struct ::wp_presentation_feedback *object, QObject *parent,
             std::function<void(bool)> complete)
        : QObject(parent), QtWayland::wp_presentation_feedback(object), complete(std::move(complete)) {
        timeout.setSingleShot(true);
        connect(&timeout, &QTimer::timeout, this, [this] { finish(false); });
        timeout.start(1000);
    }
    ~Feedback() override {
        if (isInitialized()) wl_proxy_destroy(reinterpret_cast<wl_proxy *>(object()));
    }
private:
    void wp_presentation_feedback_presented(uint32_t, uint32_t, uint32_t, uint32_t,
                                            uint32_t, uint32_t, uint32_t flags) override {
        qCDebug(fodFrameLog) << "Target presented, flags" << flags;
        finish(true);
    }
    void wp_presentation_feedback_discarded() override {
        qCDebug(fodFrameLog) << "Target discarded";
        finish(false);
    }
    void finish(bool presented) {
        if (!complete) return;
        timeout.stop();
        auto callback = std::exchange(complete, {});
        deleteLater();
        callback(presented);
    }
    QTimer timeout;
    std::function<void(bool)> complete;
};
}

FramePresentation::FramePresentation() : QWaylandClientExtensionTemplate(1) { initialize(); }
FramePresentation::~FramePresentation() { if (isActive()) destroy(); }
bool FramePresentation::wait(QQuickWindow *window, std::function<void(bool)> complete) {
    if (!isActive() || !window || !window->isExposed()) return false;
    auto *native = window->nativeInterface<QNativeInterface::Private::QWaylandWindow>();
    if (!native || !native->surface()) return false;
    new Feedback(feedback(native->surface()), this, std::move(complete));
    window->update();
    return true;
}
