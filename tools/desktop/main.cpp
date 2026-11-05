// SPDX-License-Identifier: MIT
#include <QGuiApplication>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCall>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QScreen>
#include <QTimer>
#include <QQuickWindow>
#include <QPointer>
#include <memory>
#ifdef HAVE_KDE_OVERLAY
#include "overlay.h"
#endif

class Illumination : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool active READ active NOTIFY activeChanged)
    Q_PROPERTY(QRectF targetRect READ targetRect NOTIFY targetRectChanged)
public:
    explicit Illumination(QObject *parent = nullptr) : QObject(parent) {
        auto bus = QDBusConnection::systemBus();
        bus.connect("net.reactivated.Fprint", "/org/vermeer/Fingerprint/Illumination0",
                    "org.vermeer.Fingerprint.Illumination1", "TargetRequested",
                    this, SLOT(request(qulonglong,bool)));
        bus.connect("org.freedesktop.DBus", "/org/freedesktop/DBus",
                    "org.freedesktop.DBus", "NameOwnerChanged",
                    this, SLOT(ownerChanged(QString,QString,QString)));
        watchdog.setSingleShot(true);
        connect(&watchdog, &QTimer::timeout, this, &Illumination::abandon);
    }
    bool active() const { return enabled; }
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
        connect(value, &QQuickWindow::frameSwapped, this, [this] {
            if (pendingContact && enabled) {
                pendingContact = false;
                sendContact(true);
            }
        }, Qt::QueuedConnection);
    }
    Q_INVOKABLE void contact(bool present) {
        if (!enabled) return;
        pendingContact = present;
        if (present && window) window->update();
        else if (!present) sendContact(false);
    }
    Q_INVOKABLE void abandon() {
        contact(false);
        enabled = false; generation = 0; watchdog.stop(); emit activeChanged();
    }
signals:
    void activeChanged();
    void targetRectChanged();
private slots:
    void request(qulonglong value, bool show) {
        if (show && value) {
            auto wake = QDBusMessage::createMethodCall("org.freedesktop.ScreenSaver", "/ScreenSaver",
                "org.freedesktop.ScreenSaver", "SimulateUserActivity");
            wake.setAutoStartService(false);
            QDBusConnection::sessionBus().asyncCall(wake);
            generation = value; enabled = true; watchdog.start(130000); emit activeChanged();
        } else if (!show && value == generation) {
            enabled = false; pendingContact = false; generation = 0;
            watchdog.stop(); emit activeChanged();
        }
    }
    void ownerChanged(const QString &name, const QString &, const QString &owner) {
        if (name == QStringLiteral("net.reactivated.Fprint") && owner.isEmpty()) {
            enabled = false; pendingContact = false; generation = 0;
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
    bool pendingContact = false;
    bool enabled = false;
    qulonglong generation = 0;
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
    QQmlApplicationEngine engine;
    engine.rootContext()->setContextProperty("illumination", &illumination);
    engine.load(QUrl(QStringLiteral("qrc:/target.qml")));
    if (engine.rootObjects().isEmpty()) return 1;
    auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
    if (!window) return 1;
    illumination.setWindow(window);
#ifdef HAVE_KDE_OVERLAY
    std::unique_ptr<LockscreenOverlay> overlay;
    if (app.platformName().startsWith("wayland")) {
        overlay = std::make_unique<LockscreenOverlay>();
        overlay->prepare(window);
    }
#endif
    return app.exec();
}
#include "main.moc"
