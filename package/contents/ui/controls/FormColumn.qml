// SPDX-License-Identifier: GPL-2.0-or-later
//
// FormColumn — a row of a Kirigami.FormLayout that stacks its children like a ColumnLayout, for a
// row with a Repeater anywhere inside it (or anything else that deletes child items of a Layout
// while the page is open).
//
// Why such a row must not be a Layout: Kirigami.FormLayout reads Layout.minimumWidth and
// maximumWidth of every row from JavaScript whenever a row's width changes. For a Layout without
// explicit values Qt answers from the row's grid engine (QQuickGridLayoutBase::sizeHint), and for
// each child that is a Layout too it asks that child's engine in turn. Qt updates an engine only
// when it polishes the layout, so a delegate a Repeater removed stays in its parent layout's
// engine until then; once the delegate is deleted, such a read uses freed memory and can
// crash plasmashell (Qt 6.11). This row is a plain Item: Qt answers those reads for it without any
// engine, and the ColumnLayout inside it is measured only by its own polish, which updates the
// engines below it first.
//
// The other safe shapes: the Repeater's parent is no Layout (a Column, as for InheritField's hints
// and EnvEditor's rows; a Loader also ends the chain), or the row is itself the Layout that holds
// the Repeater and sets Layout.minimumWidth and maximumWidth (StringListEditor as a row of a
// sheet): of a row the FormLayout reads only those two, while a Layout further down is asked for
// all four bounds. tst_configpages checks the rows of every page.
//
// API: the children go into the column; `spacing` is the column's (a ColumnLayout's default).
// Kirigami.FormData.*, Layout.preferredWidth, objectName and visible go on the FormColumn as on
// any other form row.

import QtQuick
import QtQuick.Layouts

Item {
    id: block

    default property alias content: column.data
    property alias spacing: column.spacing

    implicitWidth: column.implicitWidth
    implicitHeight: column.implicitHeight

    ColumnLayout {
        id: column
        width: block.width
    }
}
