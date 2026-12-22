// SPDX-License-Identifier: GPL-2.0-or-later
//
// ItemIcon — the icon of an item plus its badge slots.
//
// Slots: bottom-right "running" (count, play, pause for a kept-open terminal, pulsing while
// starting / authorizing / stopping; switch showRunningBadge), bottom-left "root" (always shown for
// an item that runs as administrator), top-right "problem" (first match of: block or error
// severity → dialog-error; invalid signature or changed signer → security-low; missing chain steps,
// untrusted launcher or warning severity → dialog-warning; failed last run while idle →
// emblem-error). Findings, signature and untrusted-launcher badges follow showSafetyBadges, the
// failed-run badge follows showRunningBadge (and showFailedRunBadge, which a delegate turns off
// when it shows the failure elsewhere); Info severity never badges.
//
// Badges are drawn on the icon only when iconPx ≥ iconSizes.medium. Smaller icons (tiles, list)
// expose the same badges through `badges` so the delegate shows them as inline icons after the
// name. `pulse()` plays the launch feedback (one scale pulse; none when animations are off).

import QtQuick
import org.kde.kirigami as Kirigami

import "../layout.js" as L
import "../kinds.js" as K

Item {
    id: itemIcon

    property string iconSource
    property string iconFallback
    property int iconPx: Kirigami.Units.iconSizes.large
    property bool hovered: false
    property bool showBadges: true

    // Row state (roles of the item model).
    property bool running: false
    property int runningCount: 0
    property string runState: ""
    property bool runAsRoot: false
    property bool blocked: false
    property string severity: ""
    property string signature: ""
    property int chainMissingSteps: 0
    property bool untrustedLauncher: false
    property string lastOutcome: ""

    // Configuration switches.
    property bool showRunningBadge: true
    property bool showSafetyBadges: true
    /// false: no failed-run badge (the delegate shows that outcome itself, e.g. the list row).
    property bool showFailedRunBadge: true

    /// Badges drawn on the icon (true) or left to the delegate as inline icons (false).
    readonly property bool badgesOnIcon: showBadges && iconPx >= Kirigami.Units.iconSizes.medium
    /// Active badges: [{slot, icon, count, colorRole, name, pulsing}] in slot order.
    readonly property var badges: showBadges ? computeBadges() : []

    implicitWidth: iconPx
    implicitHeight: iconPx

    function computeBadges() {
        const out = [];
        if (running && showRunningBadge) {
            const holding = runState === "holding";
            out.push({
                slot: "running",
                icon: holding ? "media-playback-pause" : "media-playback-start",
                count: !holding && runningCount > 1 ? runningCount : 0,
                colorRole: holding ? "neutralTextColor" : "highlightColor",
                name: holding ? i18nd(K.domain, "Finished, terminal open") : i18nd(K.domain, "Running"),
                pulsing: runState === "starting" || runState === "authorizing" || runState === "stopping"
            });
        }
        if (runAsRoot) {
            out.push({
                slot: "root",
                icon: "object-locked",
                count: 0,
                colorRole: "neutralTextColor",
                name: i18nd(K.domain, "Runs as administrator"),
                pulsing: false
            });
        }
        const problem = problemBadge();
        if (problem) {
            out.push(problem);
        }
        return out;
    }

    function problemBadge() {
        if (showSafetyBadges) {
            if (blocked || severity === "block" || severity === "error") {
                return {
                    slot: "problem", icon: "dialog-error", count: 0, mask: false, colorRole: "negativeBackgroundColor",
                    name: blocked || severity === "block" ? i18nd(K.domain, "Blocked") : i18nd(K.domain, "Will probably fail"),
                    pulsing: false
                };
            }
            if (signature === "invalid" || signature === "signer-changed") {
                return {
                    slot: "problem", icon: "security-low", count: 0, mask: false, colorRole: "negativeBackgroundColor",
                    name: i18nd(K.domain, K.signatureLabel(signature)), pulsing: false
                };
            }
        }
        if (chainMissingSteps > 0) {
            return {
                slot: "problem", icon: "dialog-warning", count: 0, mask: false, colorRole: "neutralBackgroundColor",
                name: i18ndp(K.domain, "%1 step is missing", "%1 steps are missing", chainMissingSteps), pulsing: false
            };
        }
        if (showSafetyBadges && (untrustedLauncher || severity === "warning")) {
            return {
                slot: "problem", icon: "dialog-warning", count: 0, mask: false, colorRole: "neutralBackgroundColor",
                name: untrustedLauncher ? i18nd(K.domain, "Untrusted launcher") : i18nd(K.domain, "Warning"), pulsing: false
            };
        }
        if (showRunningBadge && showFailedRunBadge && !running && K.outcomeClass(lastOutcome) === "failure") {
            return {
                slot: "problem", icon: "emblem-error", count: 0, mask: false, square: true, colorRole: "negativeBackgroundColor",
                name: i18nd(K.domain, "Last run failed"), pulsing: false
            };
        }
        return null;
    }

    function badge(slot) {
        for (const b of badges) {
            if (b.slot === slot) {
                return b;
            }
        }
        return null;
    }

    function pulse() {
        if (Kirigami.Units.longDuration > 0) {
            pulseAnimation.restart();
        }
    }

    Kirigami.Icon {
        id: icon
        objectName: "itemIconImage"
        anchors.centerIn: parent
        width: itemIcon.iconPx
        height: itemIcon.iconPx
        source: itemIcon.iconSource !== "" ? itemIcon.iconSource : itemIcon.iconFallback
        fallback: itemIcon.iconFallback !== "" ? itemIcon.iconFallback : "application-x-executable"
        active: itemIcon.hovered
        // Kirigami.Icon (6.31) is painted over later siblings once any sibling repaints after the
        // first frame: the pulsing run badge pushed the root badge under the icon. Rendered into its
        // own layer, it keeps its place in the stacking order. Only while badges are drawn on it,
        // so plain icons cost nothing extra.
        layer.enabled: itemIcon.badgesOnIcon && itemIcon.badges.length > 0

        SequentialAnimation {
            id: pulseAnimation
            NumberAnimation { target: icon; property: "scale"; to: 0.85; duration: Kirigami.Units.longDuration / 2; easing.type: Easing.OutQuad }
            NumberAnimation { target: icon; property: "scale"; to: 1.0; duration: Kirigami.Units.longDuration / 2; easing.type: Easing.InQuad }
        }
    }

    Repeater {
        model: itemIcon.badgesOnIcon ? itemIcon.badges : []
        delegate: StatusBadge {
            required property var modelData
            readonly property int size: L.badgeSize(itemIcon.iconPx, Kirigami.Units.iconSizes.small, Kirigami.Units.iconSizes.smallMedium)
            objectName: "badge-" + modelData.slot
            width: size
            height: size
            x: modelData.slot === "root" ? 0 : itemIcon.width - size
            y: modelData.slot === "problem" ? 0 : itemIcon.height - size
            iconName: modelData.icon
            count: modelData.count
            accessibleName: modelData.name
            pulsing: modelData.pulsing
            mask: modelData.mask !== false
            square: modelData.square === true
            backgroundColor: Kirigami.Theme[modelData.colorRole]
            // Saturated discs (highlight, neutral text colour) carry a light glyph: the pale
            // neutral background tint was hard to see on light icons and backgrounds.
            textColor: modelData.colorRole === "highlightColor" ? Kirigami.Theme.highlightedTextColor : Kirigami.Theme.backgroundColor
        }
    }
}
