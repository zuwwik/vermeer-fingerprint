// SPDX-License-Identifier: MIT
#include <QGuiApplication>
#include <QQuickView>
#include <QQmlContext>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCall>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDBusVariant>
#include <QScreen>
#include <QTimer>
#include <QQuickWindow>
#include <QPointer>
#include <memory>
#ifdef HAVE_KDE_OVERLAY
#include "overlay.h"
#include "presentation.h"
#endif

class Illumination : public QObject {
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.vermeer.Fingerprint.UI1")
    Q_PROPERTY(bool active READ active NOTIFY activeChanged)
    Q_PROPERTY(bool filling READ filling NOTIFY fillingChanged)
    Q_PROPERTY(QRectF targetRect READ targetRect NOTIFY targetRectChanged)
public:
    explicit Illumination(QObject *parent = nullptr) : QObject(parent) {
        auto bus = QDBusConnection::systemBus();
        bus.connect("net.reactivated.Fprint", "/org/vermeer/Fingerprint/Illumination0",
                    "org.vermeer.Fingerprint.Illumination1", "TargetRequested",
                    this, SLOT(request(qulonglong,bool)));
        bus.connect("net.reactivated.Fprint", "/org/vermeer/Fingerprint/Illumination0",
                    "org.vermeer.Fingerprint.Illumination1", "ScanComplete",
                    this, SLOT(scanComplete(qulonglong)));
        bus.connect("org.freedesktop.DBus", "/org/freedesktop/DBus",
                    "org.freedesktop.DBus", "NameOwnerChanged",
                    this, SLOT(ownerChanged(QString,QString,QString)));
        watchdog.setSingleShot(true);
        connect(&watchdog, &QTimer::timeout, this, &Illumination::refresh);
    }
    bool active() const { return enabled; }
    bool filling() const { return filled; }
    Q_SCRIPTABLE Q_INVOKABLE QVariantMap state() const {
        return {{"active", enabled}, {"filling", filled}, {"generation", generation},
                {"visible", window && window->isVisible()}, {"x", target.x()}, {"y", target.y()},
                {"width", target.width()}, {"height", target.height()}};
    }
    void refresh() {
        const auto revision = stateRevision;
        auto message = QDBusMessage::createMethodCall("net.reactivated.Fprint",
            "/org/vermeer/Fingerprint/Illumination0", "org.freedesktop.DBus.Properties", "Get");
        message << "org.vermeer.Fingerprint.Illumination1" << "ActiveGeneration";
        message.setAutoStartService(false);
        auto *watcher = new QDBusPendingCallWatcher(QDBusConnection::systemBus().asyncCall(message, 1000), this);
        connect(watcher, &QDBusPendingCallWatcher::finished, this, [this, watcher, revision] {
            QDBusPendingReply<QDBusVariant> reply = *watcher;
            if (revision == stateRevision) {
                if (reply.isError()) {
                    abandon();
                } else {
                    const auto value = reply.value().variant().toULongLong();
                    request(value ? value : generation, value != 0);
                }
            }
            watcher->deleteLater();
        });
    }
    Q_INVOKABLE void press() {
        if (enabled) { filled = true; emit fillingChanged(); }
    }
    QRectF targetRect() const { return target; }
    void setWindow(QQuickWindow *value) {
        window = value;
        window->setFlags(Qt::Tool | Qt::FramelessWindowHint | Qt::WindowStaysOnTopHint | Qt::WindowDoesNotAcceptFocus);
        connect(window, &QWindow::widthChanged, this, [this] { updateTarget(); });
        connect(window, &QWindow::heightChanged, this, [this] { updateTarget(); });
        if (window->screen()) {
            auto *screen = window->screen();
            connect(screen, &QScreen::orientationChanged, this, [this] { updateTarget(); });
        }
        updateTarget();
#ifdef HAVE_KDE_OVERLAY
        if (QGuiApplication::platformName().startsWith("wayland"))
            presentation = std::make_unique<FramePresentation>();
#endif
        connect(value, &QQuickWindow::frameSwapped, this, [this] {
#ifdef HAVE_KDE_OVERLAY
            if (presentation) return;
#endif
            if (pendingContact && enabled && filled) {
                pendingContact = false;
                sendContact(true);
            }
        }, Qt::QueuedConnection);
    }
    Q_INVOKABLE void contact(bool present) {
        if (!enabled) return;
        pendingContact = present;
        if (!present) { filled = false; emit fillingChanged(); }
        if (present && window) {
#ifdef HAVE_KDE_OVERLAY
            if (presentation) {
                const auto expectedGeneration = generation;
                const auto serial = ++contactSerial;
                if (presentation->wait(window, [this, expectedGeneration, serial](bool displayed) {
                    if (!enabled || !filled || !pendingContact || generation != expectedGeneration || serial != contactSerial)
                        return;
                    pendingContact = false;
                    if (displayed) sendContact(true);
                    else {
                        filled = false; emit fillingChanged();
                        qWarning("Fingerprint target was not presented; lift and try again");
                    }
                })) return;
                pendingContact = false; filled = false; emit fillingChanged();
                qWarning("Wayland fingerprint presentation feedback is unavailable");
                return;
            }
#endif
            window->update();
        }
        else if (!present) sendContact(false);
    }
    Q_INVOKABLE void abandon() {
        contact(false);
        enabled = false; generation = 0; watchdog.stop(); emit activeChanged();
    }
signals:
    void activeChanged();
    void fillingChanged();
    void targetRectChanged();
private slots:
    void scanComplete(qulonglong value) {
        if (value == generation) { filled = false; pendingContact = false; emit fillingChanged(); }
    }
    void request(qulonglong value, bool show) {
        ++stateRevision;
        if (show && value) {
            if (enabled && generation == value) {
                watchdog.start(130000);
                return;
            }
            // Authentication can start while PowerDevil is blanking the
            // display. A target request is not user activity: keep the
            // overlay ready without waking the screen back up.
            generation = value; enabled = true; filled = false; pendingContact = false; watchdog.start(130000);
            emit fillingChanged(); emit activeChanged();
        } else if (!show && value == generation) {
            enabled = false; filled = false; pendingContact = false; generation = 0;
            emit fillingChanged();
            watchdog.stop(); emit activeChanged();
        }
    }
    void ownerChanged(const QString &name, const QString &, const QString &owner) {
        if (name != QStringLiteral("net.reactivated.Fprint")) return;
        ++stateRevision;
        if (!owner.isEmpty()) { refresh(); return; }
        if (owner.isEmpty()) {
            enabled = false; filled = false; pendingContact = false; generation = 0;
            emit fillingChanged();
            watchdog.stop(); emit activeChanged();
        }
    }
private:
    void updateTarget() {
        if (!window || window->width() < 1 || window->height() < 1 || !window->screen()) return;
        const qreal w = qMin(window->width(), window->height());
        const qreal h = qMax(window->width(), window->height());
        const qreal diameter = w * 248 / 1440;
        const QRectF portrait(w / 2 - diameter / 2, h * 2882 / 3200 - diameter / 2, diameter, diameter);
        auto orientation = window->screen()->orientation();
        if (orientation == Qt::PrimaryOrientation)
            orientation = window->height() > window->width() ? Qt::PortraitOrientation : Qt::LandscapeOrientation;
        const auto transform = window->screen()->transformBetween(Qt::PortraitOrientation, orientation,
                                                                   QRect(0, 0, window->width(), window->height()));
        target = transform.mapRect(portrait);
        window->setMask(QRegion(target.toAlignedRect(), QRegion::Ellipse));
        pendingContact = false;
        emit targetRectChanged();
    }
    QRectF target;
    void sendContact(bool present) {
        auto message = QDBusMessage::createMethodCall("net.reactivated.Fprint",
            "/org/vermeer/Fingerprint/Illumination0",
            "org.vermeer.Fingerprint.Illumination1", "Contact");
        message << QVariant::fromValue(generation) << present;
        message.setAutoStartService(false);
        auto *watcher = new QDBusPendingCallWatcher(QDBusConnection::systemBus().asyncCall(message), this);
        connect(watcher, &QDBusPendingCallWatcher::finished, this, [watcher] {
            const QDBusPendingReply<> reply = *watcher;
            if (reply.isError()) qWarning() << "Fingerprint contact rejected:" << reply.error().message();
            watcher->deleteLater();
        });
    }
    QPointer<QQuickWindow> window;
#ifdef HAVE_KDE_OVERLAY
    std::unique_ptr<FramePresentation> presentation;
    quint64 contactSerial = 0;
#endif
    bool pendingContact = false;
    bool enabled = false, filled = false;
    qulonglong generation = 0;
    quint64 stateRevision = 0;
    QTimer watchdog;
};
int main(int argc, char **argv) {
    QGuiApplication app(argc, argv);
    app.setApplicationName("Vermeer fingerprint illumination");
    app.setQuitOnLastWindowClosed(false);
    app.setDesktopFileName("org.vermeer.Fingerprint");
    if (!QDBusConnection::sessionBus().registerService("org.vermeer.Fingerprint.UI"))
        return 0;
    Illumination illumination;
    QQuickView view;
    view.setResizeMode(QQuickView::SizeRootObjectToView);
    view.setColor(Qt::transparent);
    view.setTitle("Fingerprint");
    view.rootContext()->setContextProperty("illumination", &illumination);
    view.setSource(QUrl(QStringLiteral("qrc:/target.qml")));
    if (view.status() == QQuickView::Error) return 1;
    auto *window = &view;
    illumination.setWindow(window);
    QDBusConnection::sessionBus().registerObject("/org/vermeer/Fingerprint/UI", &illumination,
                                                 QDBusConnection::ExportScriptableInvokables);
    QObject::connect(&illumination, &Illumination::activeChanged, window, [&] {
        if (illumination.active()) window->showFullScreen();
        else window->hide();
    });
#ifdef HAVE_KDE_OVERLAY
    std::unique_ptr<LockscreenOverlay> overlay;
    if (app.platformName().startsWith("wayland")) {
        overlay = std::make_unique<LockscreenOverlay>();
        overlay->prepare(window);
    }
#endif
    illumination.refresh();
    return app.exec();
}
#include "main.moc"
