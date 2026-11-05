// SPDX-License-Identifier: MIT
// Developer-only visual target in the stock Vermeer sensor region.
import QtQuick
import QtQuick.Window

Window {
    id: window
    title: "Fingerprint illumination test"
    visible: true
    visibility: Window.FullScreen
    color: "black"
    property bool reportedFrame: false
    property int touches: 0

    onFrameSwapped: {
        if (!reportedFrame) {
            console.log("FP_UI_READY", width, height, Screen.devicePixelRatio)
            reportedFrame = true
        }
    }
    Text {
        anchors.horizontalCenter: parent.horizontalCenter
        y: parent.height * 0.15
        text: "Проверка датчика отпечатка\nКасаний: " + window.touches
        horizontalAlignment: Text.AlignHCenter
        color: "white"
        font.pixelSize: Math.max(14, window.width / 26)
    }
    Rectangle {
        width: window.width * 248 / 1440
        height: width
        radius: width / 2
        x: window.width / 2 - width / 2
        y: window.height * 2882 / 3200 - height / 2
        color: "white"
        visible: window.height > window.width
        MouseArea {
            anchors.fill: parent
            id: touchArea
            onPressed: (mouse) => {
                let dx = mouse.x - width / 2
                let dy = mouse.y - height / 2
                if (dx * dx + dy * dy <= width * width / 4) {
                    window.touches++
                    console.log("FP_FINGER_DOWN")
                    contactTimer.restart()
                }
            }
            onReleased: {
                contactTimer.stop()
                console.log("FP_FINGER_UP")
            }
            onCanceled: {
                contactTimer.stop()
                console.log("FP_FINGER_UP")
            }
            Timer {
                id: contactTimer
                interval: 150
                onTriggered: {
                    if (touchArea.pressed)
                        console.log("FP_FINGER_READY")
                }
            }
        }
    }
    Timer { interval: 120000; running: true; onTriggered: Qt.quit() }
    Item { anchors.fill: parent; focus: true; Keys.onEscapePressed: Qt.quit() }
}
