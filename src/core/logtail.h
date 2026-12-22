// SPDX-License-Identifier: GPL-2.0-or-later
//
// LogTail — live view of one run's output for LogFlyout.qml, from a log file or from the journal.
// Creatable in QML; one instance per open viewer.
//
// File source: O_RDONLY|O_CLOEXEC (never creates), start at max(0, size − 256 KiB) from a line
// start (truncated), wake-ups from QFileSystemWatcher coalesced 200 ms plus a 1 s poll while
// following, truncation detection (reset), at most 1 MiB read per wake. Decoding: UTF-8 with
// replacement (stateful across reads), CRLF → LF, only the text after a lone CR kept, ANSI
// escape sequences removed, other C0 controls except TAB dropped. The last line without a
// newline is a live row updated in place. Ring buffer of maxLines rows (front removed in blocks
// of maxLines/10). Journal source (path "", journalId set): async
// `journalctl --user --no-pager -o cat -n <maxLines> SYSLOG_IDENTIFIER=<id>` (+ -f when
// following); the process is killed when the source changes, a moment after following stops, or
// when the object dies.
// hideMeta filters the "# " lines LogStore wrote. A missing file sets errorText "missing" and is
// picked up when it appears.

#pragma once

#include <QAbstractListModel>
#include <QHash>
#include <QQmlEngine>
#include <QString>

#include <memory>

namespace SLB
{
class LogTail : public QAbstractListModel
{
    Q_OBJECT
    QML_ELEMENT

    /// INPUT: absolute log file path. Setting it (or journalId) restarts the tail.
    Q_PROPERTY(QString path READ path WRITE setPath NOTIFY pathChanged)
    /// INPUT: SyslogIdentifier of a journal-mode run; used when path is "".
    Q_PROPERTY(QString journalId READ journalId WRITE setJournalId NOTIFY journalIdChanged)
    /// INPUT: keep following new output (true while the run is active). false = read once.
    Q_PROPERTY(bool follow READ follow WRITE setFollow NOTIFY followChanged)
    /// INPUT: ring buffer size in lines (100..100000, default 5000); loadEarlier() adds what it loads.
    Q_PROPERTY(int maxLines READ maxLines WRITE setMaxLines NOTIFY maxLinesChanged)
    /// INPUT: hide the "# " header/footer lines LogStore writes (default false).
    Q_PROPERTY(bool hideMeta READ hideMeta WRITE setHideMeta NOTIFY hideMetaChanged)
    /// STATE: the source is open.
    Q_PROPERTY(bool available READ available NOTIFY availableChanged)
    /// STATE: "missing", "permission", "journalctl" or journalctl's stderr.
    Q_PROPERTY(QString errorText READ errorText NOTIFY errorTextChanged)
    /// STATE: number of rows in the buffer.
    Q_PROPERTY(int count READ rowCount NOTIFY countChanged)
    /// STATE: older output exists that loadEarlier() can bring into the buffer (before the window, or dropped by the
    /// ring buffer). Never what clearView() removed.
    Q_PROPERTY(bool truncated READ truncated NOTIFY truncatedChanged)
    /// STATE: current size of the log file (file source).
    Q_PROPERTY(qint64 fileSize READ fileSize NOTIFY fileSizeChanged)

public:
    enum Role { LineRole = Qt::UserRole + 1, MetaRole /* bool: LogStore "# " line */ };
    Q_ENUM(Role)

    explicit LogTail(QObject *parent = nullptr);
    ~LogTail() override;

    int rowCount(const QModelIndex &parent = {}) const override;
    QVariant data(const QModelIndex &index, int role) const override;
    QHash<int, QByteArray> roleNames() const override; // "line", "meta"

    QString path() const;
    void setPath(const QString &path);
    QString journalId() const;
    void setJournalId(const QString &journalId);
    bool follow() const;
    void setFollow(bool follow);
    int maxLines() const;
    void setMaxLines(int maxLines);
    bool hideMeta() const;
    void setHideMeta(bool hideMeta);
    bool available() const;
    QString errorText() const;
    bool truncated() const;
    qint64 fileSize() const;

    Q_INVOKABLE QString allText() const; // buffer joined with "\n" (Copy button)
    Q_INVOKABLE void loadEarlier(); // file source: another 256 KiB before the first line in the buffer
    Q_INVOKABLE void clearView(); // empties the buffer; keeps following from now
    Q_INVOKABLE void refresh(); // reopen + re-read

Q_SIGNALS:
    void linesAppended(int first, int last); // after rowsInserted; QML autoscrolls when at bottom
    void reset(); // after a full reload (truncation detected, source changed)
    void pathChanged();
    void journalIdChanged();
    void followChanged();
    void maxLinesChanged();
    void hideMetaChanged();
    void availableChanged();
    void errorTextChanged();
    void countChanged();
    void truncatedChanged();
    void fileSizeChanged();

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
