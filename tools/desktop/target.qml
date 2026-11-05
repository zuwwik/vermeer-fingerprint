// SPDX-License-Identifier: MIT
import QtQuick
import QtQuick.Window
Window {
    id: window
    visibility: illumination.active ? Window.FullScreen : Window.Hidden
    title: "Fingerprint"
    color: "transparent"
    Rectangle {
        id: target
        width: illumination.targetRect.width
        height: illumination.targetRect.height
        radius: width / 2
        x: illumination.targetRect.x
        y: illumination.targetRect.y
        color: "white"
        MouseArea {
            id: area
            anchors.fill: parent
            onPressed: (mouse) => {
                let dx = mouse.x - width / 2
                let dy = mouse.y - height / 2
                if (dx * dx + dy * dy <= width * width / 4)
                    stableContact.restart()
            }
            onReleased: { stableContact.stop(); illumination.contact(false) }
            onCanceled: { stableContact.stop(); illumination.contact(false) }
            Timer {
                id: stableContact
                interval: 150
                onTriggered: if (area.pressed) illumination.contact(true)
            }
        }
    }
}
