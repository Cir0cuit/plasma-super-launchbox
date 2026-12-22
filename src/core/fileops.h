// SPDX-License-Identifier: GPL-2.0-or-later
//
// FileOps — file operations started by the user: make executable, copy/move dropped files into a
// watched folder (KIO jobs registered with the job tracker), open the containing folder, open URLs
// of Type=Link launchers and log files (KIO::OpenUrlJob), copy text to the clipboard, and the
// "Remove write access for others" fix. All asynchronous; every operation ends with one
// finished(op, paths, ok, error) signal.
//
// Op ids of finished(): "make-executable", "copy", "move", "open-folder", "open-url", "open-file",
// "copy-text", "chmod-go-w". A failure without an error text was cancelled by the user.

#pragma once

#include <QList>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QUrl>

#include <memory>

namespace SLB
{
class FileOps : public QObject
{
    Q_OBJECT
public:
    explicit FileOps(QObject *parent = nullptr);
    ~FileOps() override;

    void makeExecutable(const QStringList &paths); // chmod u+x (+ g/o x where r is set), async; emits done per path
    void copyInto(const QList<QUrl> &sources, const QString &folder); // KIO::copy, job registered with KIO::getJobTracker()
    void moveInto(const QList<QUrl> &sources, const QString &folder); // KIO::move
    void openContainingFolder(const QString &path); // KIO::highlightInFileManager
    void openUrl(const QString &url); // KIO::OpenUrlJob (Type=Link launchers)
    void openFile(const QString &path); // log files: default text editor via OpenUrlJob
    void copyToClipboard(const QString &text);
    void removeWriteForOthers(const QString &path, uint privateGid); // result finished("chmod-go-w", …)

Q_SIGNALS:
    void finished(const QString &op, const QStringList &paths, bool ok, const QString &error);

private:
    struct Private;
    std::unique_ptr<Private> d;
};
}
