// SPDX-License-Identifier: GPL-2.0-or-later
//
// FlyoutDialog — the host of every flyout.
//
// Two hosts, created when the flyout first opens:
//  * desktop (`!inPopup`): a PlasmaCore.Dialog (PopupMenu, floating, stays on top, hides when its
//    window is deactivated) anchored to visualParent;
//  * panel popup (`inPopup`): a modal, dimmed QQC2.Popup centred in the popup window's overlay, so
//    the panel popup keeps the focus and stays open while the flyout is used (a second window would
//    take the focus and the popup would hide). Its width is min(widthUnits, popup width − margins).
// Both show a title row (icon, level-4 heading in plain text that wraps to two lines at most, close button), then `contentItem`
// (supplied by the flyout file, a ColumnLayout in the View colour set), then `footer` right-aligned.
// The width is constant per flyout; the height follows the content up to maxHeightUnits (or the
// popup height); lists inside the content scroll. Nothing depends on the widget's size.
//
// Screen fit (desktop host): PlasmaCore.Dialog puts a Floating dialog above visualParent, else
// below it, and does not move a dialog back that fits on neither side. open() therefore caps the
// height at the larger room above or below visualParent inside the screen's available area (the
// containment's availableScreenRect, so panels are left free). When the flyout does not fit
// there and the screen has more room over the widget (a tall widget, flyouts anchored to the whole
// view), the dialog is anchored to an empty item at the widget's bottom edge instead: it then opens
// upwards over the widget, capped at the room from that edge to the top of the available area.
//
// Focus: open() focuses initialFocusItem, else the first text field of the content, else
// the footer's default button (highlighted). Enter presses the button that has the focus, else that
// default button, unless the focus is in a multi-line text area; Esc, the close button and (in-popup host) a click outside emit
// userClosed() and close the flyout. A desktop flyout that hides because its window lost the focus
// does NOT emit userClosed: a pending launch stays pending.
//
// objectName of a flyout = its file's base name; tests find hosts through `host`.

import QtQuick
import QtQuick.Controls as QQC2
import QtQuick.Layouts
import QtQuick.Templates as T
import org.kde.kirigami as Kirigami
import org.kde.plasma.core as PlasmaCore
import org.kde.plasma.components as PlasmaComponents3
import org.kde.plasma.plasmoid

import "../kinds.js" as K

QtObject {
    id: flyout

    property Item visualParent
    property bool inPopup: Plasmoid.formFactor === PlasmaCore.Types.Horizontal
                        || Plasmoid.formFactor === PlasmaCore.Types.Vertical
    property string title
    property string iconName
    property real widthUnits: 24             // content width in grid units
    property real maxHeightUnits: 30
    property Item contentItem                // a ColumnLayout supplied by the flyout file
    property Item footer                     // button row (RowLayout), optional
    /// Item that gets the focus on open (optional; focusFirst() picks one otherwise).
    property Item initialFocusItem: null
    readonly property bool visible: internal.host !== null && internal.host.visible === true
    /// The current host (PlasmaCore.Dialog or QQC2.Popup), null before the first open().
    readonly property QtObject host: internal.host

    signal userClosed()                      // Esc, the close button, a click outside (in-popup host)
    signal opened()

    function open() {
        if (internal.host && internal.hostInPopup !== inPopup) {
            internal.destroyHost();
        }
        if (!internal.host) {
            internal.createHost();
        }
        if (!internal.host) {
            return;
        }
        internal.closingByCode = false;
        if (inPopup) {
            internal.host.open();
        } else {
            internal.fitToScreen();
            internal.host.visible = true;
        }
        Qt.callLater(internal.focusFirst);
        opened();
    }

    function close() {
        if (!internal.host) {
            return;
        }
        internal.closingByCode = true;
        if (inPopup) {
            internal.host.close();
        } else {
            internal.host.visible = false;
        }
        internal.closingByCode = false;
    }

    /// Esc / close button.
    function dismiss() {
        userClosed();
        close();
    }

    /// The footer's default button (highlighted, enabled, visible) or null.
    function defaultButton() {
        return internal.findDefault(footer);
    }

    property QtObject internal: QtObject {
        property QtObject host: null
        property bool hostInPopup: false
        property bool closingByCode: false
        /// Desktop host: the height the frame may use (screen fit, set by fitToScreen()).
        property real roomHeight: Infinity
        /// Desktop host: the empty anchor item at the widget's bottom edge, or null (screen fit).
        property Item insideAnchor: null

        /// The available area of the screen visualParent is on, in global coordinates ({top, bottom}).
        function availableArea(item) {
            const screen = item.Screen; // the attached Screen of the item's window (Plasma views have no Window.screen)
            if (!screen || !(screen.height > 0)) {
                return null;
            }
            const containment = Plasmoid?.containment ?? null;
            const rect = containment ? containment.availableScreenRect : undefined;
            if (rect && rect.height > 0) {
                return { top: screen.virtualY + rect.y, bottom: screen.virtualY + rect.y + rect.height };
            }
            // no containment (tests): the screen minus the panels' share of the whole desktop, kept free
            // at both edges because their side is not known
            const reserved = Math.max(0, screen.height - screen.desktopAvailableHeight);
            return { top: screen.virtualY + reserved, bottom: screen.virtualY + screen.height - reserved };
        }

        function fitToScreen() {
            const item = flyout.visualParent;
            const frame = host && host.frameLoader ? host.frameLoader.item : null;
            const area = item ? availableArea(item) : null;
            if (insideAnchor) {
                insideAnchor.destroy();
                insideAnchor = null;
            }
            if (!item || !frame || !area) {
                roomHeight = Infinity;
                return;
            }
            // the dialog's own frame and the gap Plasma keeps to the screen edge
            const slack = 2 * Kirigami.Units.gridUnit;
            const top = item.mapToGlobal(0, 0).y;
            const bottom = top + item.height;
            const beside = Math.max(top - area.top, area.bottom - bottom) - slack;
            const edge = Math.min(bottom, area.bottom);
            const over = edge - area.top - slack;
            if (beside >= frame.wantedHeight || beside >= over) {
                roomHeight = Math.max(beside, 0);
                return;
            }
            insideAnchor = anchorComponent.createObject(item, { y: edge - top, width: item.width });
            roomHeight = Math.max(over, 0);
        }

        function rootItem(item) {
            let p = item;
            while (p && p.parent) {
                p = p.parent;
            }
            return p;
        }

        function createHost() {
            if (flyout.inPopup) {
                const parentItem = rootItem(flyout.visualParent);
                if (!parentItem) {
                    console.warn("SLB flyout: no window to show", flyout.objectName, "in");
                    return;
                }
                host = popupComponent.createObject(parentItem);
            } else {
                host = dialogComponent.createObject(flyout);
            }
            hostInPopup = flyout.inPopup;
        }

        function destroyHost() {
            if (insideAnchor) {
                insideAnchor.destroy();
                insideAnchor = null;
            }
            if (host) {
                const old = host;
                host = null;
                if (flyout.contentItem) {
                    flyout.contentItem.parent = null;
                }
                if (flyout.footer) {
                    flyout.footer.parent = null;
                }
                old.destroy();
            }
        }

        function findDefault(item) {
            if (!item) {
                return null;
            }
            if (item.highlighted === true && item.enabled && item.visible && typeof item.clicked === "function") {
                return item;
            }
            const kids = item.children || [];
            for (let i = 0; i < kids.length; ++i) {
                const found = findDefault(kids[i]);
                if (found) {
                    return found;
                }
            }
            return null;
        }

        function findTextField(item) {
            if (!item || !item.visible) {
                return null;
            }
            if (item.enabled && "echoMode" in item && "selectAll" in item && !item.readOnly) {
                return item;
            }
            const kids = item.children || [];
            for (let i = 0; i < kids.length; ++i) {
                const found = findTextField(kids[i]);
                if (found) {
                    return found;
                }
            }
            return null;
        }

        function focusFirst() {
            if (!host || !flyout.visible) {
                return;
            }
            const target = flyout.initialFocusItem || findTextField(flyout.contentItem) || findDefault(flyout.footer);
            if (target) {
                target.forceActiveFocus(Qt.PopupFocusReason);
            }
        }

        function multiLineFocus(item) {
            return item && "textDocument" in item && !item.readOnly && !("echoMode" in item);
        }

        function triggerDefault(focusItem) {
            if (multiLineFocus(focusItem)) {
                return false;
            }
            const button = findDefault(flyout.footer);
            // Plasma's buttons react to Space only: without this, Enter on Cancel would run the program.
            // A check box or radio button is a choice, not a command: Enter there confirms the dialog
            // (a click would undo the tick the user has just made).
            const choice = focusItem instanceof T.CheckBox || focusItem instanceof T.RadioButton;
            if (focusItem && focusItem !== button && !choice && focusItem.enabled && typeof focusItem.click === "function") {
                focusItem.click();
                return true;
            }
            if (button) {
                button.clicked();
                return true;
            }
            return false;
        }
    }

    // Frame shared by both hosts.
    property Component frameComponent: Component {
        FocusScope {
            id: frame

            property real availableWidth: Infinity
            property real availableHeight: Infinity
            readonly property real frameWidth: Math.min(flyout.widthUnits * Kirigami.Units.gridUnit, availableWidth)
            readonly property real maxHeight: Math.min(flyout.maxHeightUnits * Kirigami.Units.gridUnit, availableHeight)
            /// The height without the available-space limit (screen fit).
            readonly property real wantedHeight: Math.min(column.implicitHeight, flyout.maxHeightUnits * Kirigami.Units.gridUnit)

            width: frameWidth
            height: Math.min(column.implicitHeight, maxHeight)
            implicitWidth: frameWidth
            implicitHeight: height
            focus: true

            Kirigami.Theme.colorSet: Kirigami.Theme.View
            Kirigami.Theme.inherit: false

            Keys.onEscapePressed: event => {
                event.accepted = true;
                flyout.dismiss();
            }
            Keys.onReturnPressed: event => {
                event.accepted = internal.triggerDefault(frame.Window.activeFocusItem);
            }
            Keys.onEnterPressed: event => {
                event.accepted = internal.triggerDefault(frame.Window.activeFocusItem);
            }

            ColumnLayout {
                id: column
                anchors.fill: parent
                spacing: Kirigami.Units.smallSpacing

                RowLayout {
                    objectName: "flyoutTitleRow"
                    spacing: Kirigami.Units.smallSpacing
                    Layout.fillWidth: true

                    Kirigami.Icon {
                        visible: flyout.iconName !== ""
                        source: flyout.iconName
                        Layout.preferredWidth: Kirigami.Units.iconSizes.smallMedium
                        Layout.preferredHeight: Kirigami.Units.iconSizes.smallMedium
                    }
                    Kirigami.Heading {
                        objectName: "flyoutTitle"
                        level: 4
                        text: flyout.title
                        textFormat: Text.PlainText
                        // a long question still reads whole in a narrow flyout
                        wrapMode: Text.Wrap
                        maximumLineCount: 2
                        elide: Text.ElideRight
                        Layout.fillWidth: true
                    }
                    PlasmaComponents3.ToolButton {
                        objectName: "flyoutCloseButton"
                        icon.name: "window-close-symbolic"
                        display: PlasmaComponents3.AbstractButton.IconOnly
                        text: i18ndc(K.domain, "@action:button", "Close")
                        Accessible.name: text
                        PlasmaComponents3.ToolTip.text: text
                        PlasmaComponents3.ToolTip.visible: hovered
                        PlasmaComponents3.ToolTip.delay: Kirigami.Units.toolTipDelay
                        onClicked: flyout.dismiss()
                    }
                }

                Item {
                    id: contentSlot
                    objectName: "flyoutContentSlot"
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    Layout.preferredHeight: flyout.contentItem ? flyout.contentItem.implicitHeight : 0
                    implicitHeight: flyout.contentItem ? flyout.contentItem.implicitHeight : 0

                    Component.onCompleted: {
                        if (flyout.contentItem) {
                            flyout.contentItem.parent = contentSlot;
                            flyout.contentItem.anchors.fill = contentSlot;
                        }
                    }
                }

                Item {
                    id: footerSlot
                    objectName: "flyoutFooterSlot"
                    visible: flyout.footer !== null
                    Layout.alignment: Qt.AlignRight
                    Layout.preferredWidth: flyout.footer ? flyout.footer.implicitWidth : 0
                    Layout.preferredHeight: flyout.footer ? flyout.footer.implicitHeight : 0
                    implicitWidth: flyout.footer ? flyout.footer.implicitWidth : 0
                    implicitHeight: flyout.footer ? flyout.footer.implicitHeight : 0

                    Component.onCompleted: {
                        if (flyout.footer) {
                            flyout.footer.parent = footerSlot;
                            flyout.footer.anchors.fill = footerSlot;
                        }
                    }
                }
            }
        }
    }

    property Component dialogComponent: Component {
        PlasmaCore.Dialog {
            id: dialog
            objectName: flyout.objectName + "Host"
            type: PlasmaCore.Dialog.PopupMenu
            location: PlasmaCore.Types.Floating
            hideOnWindowDeactivate: true
            flags: Qt.WindowStaysOnTopHint
            visualParent: internal.insideAnchor ?? flyout.visualParent
            mainItem: frameLoader.item

            property Loader frameLoader: Loader {
                sourceComponent: flyout.frameComponent
                onLoaded: {
                    item.availableHeight = Qt.binding(() => internal.roomHeight);
                }
            }
        }
    }

    /// Screen fit: the anchor at the widget's bottom edge (zero height, the widget's width).
    property Component anchorComponent: Component {
        Item {
            objectName: "flyoutInsideAnchor"
            x: 0
            height: 0
        }
    }

    property Component popupComponent: Component {
        QQC2.Popup {
            id: popup
            objectName: flyout.objectName + "Host"
            modal: true
            dim: true
            focus: true
            closePolicy: QQC2.Popup.CloseOnEscape | QQC2.Popup.CloseOnPressOutside
            anchors.centerIn: parent
            padding: Kirigami.Units.largeSpacing
            // The frame must be a child of the content item: a Control only reparents a content item
            // that has no parent yet, and a Loader parents what it loads to itself, so neither the
            // loaded frame nor a sized Loader (it would overwrite the frame's size bindings) can be
            // the content item. A holder sized by the frame's implicit size takes the Loader.
            contentItem: Item {
                implicitWidth: popupFrameLoader.item ? popupFrameLoader.item.implicitWidth : 0
                implicitHeight: popupFrameLoader.item ? popupFrameLoader.item.implicitHeight : 0

                Loader {
                    id: popupFrameLoader
                    focus: true // a Loader is a focus scope: the frame's focus needs it
                    sourceComponent: flyout.frameComponent
                    onLoaded: {
                        item.availableWidth = Qt.binding(() => popup.parent ? popup.parent.width - 2 * Kirigami.Units.largeSpacing - 2 * popup.padding : Infinity);
                        item.availableHeight = Qt.binding(() => popup.parent ? popup.parent.height - 2 * Kirigami.Units.largeSpacing - 2 * popup.padding : Infinity);
                    }
                }
            }
            background: Rectangle {
                color: Kirigami.Theme.backgroundColor
                radius: Kirigami.Units.cornerRadius
                border.width: 1
                border.color: Kirigami.ColorUtils.linearInterpolation(Kirigami.Theme.backgroundColor, Kirigami.Theme.textColor, Kirigami.Theme.frameContrast)
            }
            onClosed: {
                if (!internal.closingByCode) {
                    flyout.userClosed();
                }
            }

            /// The same member as the desktop host's (the frame is frameLoader.item).
            readonly property Loader frameLoader: popupFrameLoader
        }
    }

    Component.onDestruction: internal.destroyHost()
}
