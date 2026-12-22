// SPDX-License-Identifier: GPL-2.0-or-later
//
// slb-probe — parses untrusted file formats outside plasmashell.
// Started only by IconProvider and SignatureChecker (async QProcess, 10 s timeout, more for the
// digest of a large file, environment with QT_QPA_PLATFORM=offscreen). A parser bug therefore kills this process, never the panel.
//
//   slb-probe --version                  "slb-probe <version> <extractorVersion>\n", exit 0
//   slb-probe extract <file> <outBase>   writes <outBase>.png (icon, longest side ≤ 256 px, if any),
//                                        <outBase>.desktop (AppImage only, if any), <outBase>.json,
//                                        and prints the JSON on stdout
//   slb-probe digest <file>              {"signed","digest","signature","key"} of an AppImage type 2
//
// Exit codes: 0 ok; 2 unsupported kind (not an AppImage type 2 or a PE file); 3 parse error (the
// structure cannot be read, the file is not a regular file); 1 usage or output error.
//
// Before anything else the probe sets RLIMIT_AS = 1 GiB and RLIMIT_CPU = 10 s; `digest` raises the
// latter for a large signed file (appImageDigestSeconds) before it reads the file. Builds with
// AddressSanitizer skip RLIMIT_AS (its shadow memory reserves terabytes of address space); the
// CPU limit stays. The inspected file is opened with O_RDONLY|O_NONBLOCK|O_CLOEXEC and must be
// a regular file by fstat on that descriptor. Nothing inspected is ever executed.
//
// Output files are created exclusively (QIODevice::NewOnly, mode 0600): an existing file or
// symlink at <outBase>.* is an error, so the probe never writes through a planted link.
//
// Icons: the AppImage .DirIcon (or its fallbacks, see appimage.cpp) or the first RT_GROUP_ICON of
// a PE file is decoded by Qt's own PNG and XPM readers or by one of Qt's ICO, JPEG and SVG plugins,
// chosen by the first bytes and loaded by name; the largest image of an .ico is taken (of several
// the one with the most colours), images above 8192 px per side are refused, and the result is
// re-encoded as PNG scaled to at most 256 px. plasmashell only ever decodes this PNG. Qt never
// searches for image plugins here (its library paths are empty): other installed ones, some of
// which start further programs (EPS: Ghostscript), stay out of reach, also for a picture inside an
// SVG.
// Desktop values in the JSON (name, comment, version, terminal) are the unlocalised keys; core
// reads the localised name from <outBase>.desktop with KDesktopFile.
//
// Squashfs compressions the built-in reader does not support (lzo, lz4, legacy lzma) fall back to
// `unsquashfs` ≥ 4.5 from PATH: `-o <offset> -l` lists the image, the root .desktop and .DirIcon
// are picked here and read with `-cat` (stdout capped, 5 s per call); without a usable unsquashfs
// the JSON says "error":"unsupported-compression" and the exit code is 0. unsquashfs runs with
// `-p 1`: it inherits RLIMIT_AS, and its default of one thread per CPU cannot create its threads
// within 1 GiB on machines with many CPUs ("Failed to create thread", verified with 4.6.1 on 22
// CPUs). `unsquashfs -version` exits 1 after printing the version, so its exit code is ignored.

#include <QBuffer>
#include <QByteArray>
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QFile>
#include <QGuiApplication>
#include <QImage>
#include <QImageIOHandler>
#include <QImageIOPlugin>
#include <QImageReader>
#include <QImageWriter>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPluginLoader>
#include <QProcess>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QString>
#include <QStringList>

#include <cstdio>
#include <cstring>
#include <limits>
#include <memory>
#include <optional>

#include <fcntl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

#include "appimage.h"
#include "elf.h"
#include "pe.h"
#include "slbglobal.h"

#if defined(__SANITIZE_ADDRESS__)
#define SLB_PROBE_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define SLB_PROBE_ASAN 1
#endif
#endif

namespace
{
constexpr int kExitOk = 0;
constexpr int kExitUsage = 1;
constexpr int kExitUnsupported = 2;
constexpr int kExitParse = 3;

constexpr int kMaxIconSide = 256;
constexpr int kMaxSourceSide = 8192;
constexpr int kMaxIcoImages = 64;
constexpr qint64 kMaxDesktop = 64 * 1024;
constexpr qint64 kMaxIcon = 8 * 1024 * 1024;
constexpr qint64 kMaxListing = 4 * 1024 * 1024;
constexpr int kToolTimeoutMs = 5000;
constexpr int kCpuSeconds = 10;

QStringList s_pluginPaths; // Qt's plugin directories, before main() emptied the library paths

/// maxCpuSeconds: how far allowCpu() may raise the CPU limit.
void setLimits(int maxCpuSeconds)
{
#if !defined(SLB_PROBE_ASAN)
    const rlimit as{1024ull * 1024 * 1024, 1024ull * 1024 * 1024};
    setrlimit(RLIMIT_AS, &as);
#endif
    const rlimit cpu{kCpuSeconds, rlim_t(maxCpuSeconds)};
    setrlimit(RLIMIT_CPU, &cpu);
}

void allowCpu(int seconds)
{
    rlimit cpu{};
    if (getrlimit(RLIMIT_CPU, &cpu) == 0) {
        cpu.rlim_cur = std::min(rlim_t(seconds), cpu.rlim_max);
        setrlimit(RLIMIT_CPU, &cpu);
    }
}

void fail(const char *what, const QString &detail = {})
{
    std::fprintf(stderr, "slb-probe: %s%s%s\n", what, detail.isEmpty() ? "" : ": ", qPrintable(detail));
}

/// Opens a regular file without blocking on FIFOs or devices.
std::unique_ptr<QFile> openInput(const QString &path)
{
    const int fd = ::open(QFile::encodeName(path).constData(), O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return nullptr;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        return nullptr;
    }
    auto file = std::make_unique<QFile>();
    if (!file->open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        return nullptr;
    }
    return file;
}

bool writeNew(const QString &path, const QByteArray &data)
{
    QFile out(path);
    if (!out.open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
        return false;
    }
    out.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner);
    const bool ok = out.write(data) == data.size();
    out.close();
    if (!ok) {
        QFile::remove(path);
    }
    return ok;
}

QString unescapeDesktop(const QByteArray &raw)
{
    QString v = QString::fromUtf8(raw);
    QString out;
    out.reserve(v.size());
    for (qsizetype i = 0; i < v.size(); ++i) {
        const QChar c = v.at(i);
        if (c == QLatin1Char('\\') && i + 1 < v.size()) {
            const QChar n = v.at(++i);
            switch (n.toLatin1()) {
            case 's':
                out += QLatin1Char(' ');
                break;
            case 'n':
                out += QLatin1Char('\n');
                break;
            case 't':
                out += QLatin1Char('\t');
                break;
            case 'r':
                out += QLatin1Char('\r');
                break;
            case '\\':
                out += QLatin1Char('\\');
                break;
            default:
                out += QLatin1Char('\\');
                out += n;
                break;
            }
        } else {
            out += c;
        }
    }
    return out;
}

/// The unlocalised [Desktop Entry] keys the JSON carries.
struct DesktopKeys {
    QString name, comment, version;
    bool terminal = false;
};

DesktopKeys parseDesktop(const QByteArray &desktop)
{
    DesktopKeys keys;
    bool inGroup = false;
    const QList<QByteArray> lines = desktop.split('\n');
    for (QByteArray line : lines) {
        line = line.trimmed();
        if (line.isEmpty() || line.startsWith('#')) {
            continue;
        }
        if (line.startsWith('[')) {
            inGroup = line == "[Desktop Entry]";
            continue;
        }
        if (!inGroup) {
            continue;
        }
        const qsizetype eq = line.indexOf('=');
        if (eq <= 0) {
            continue;
        }
        const QByteArray key = line.left(eq).trimmed();
        const QByteArray value = line.mid(eq + 1).trimmed();
        if (key == "Name" && keys.name.isEmpty()) {
            keys.name = unescapeDesktop(value);
        } else if (key == "Comment" && keys.comment.isEmpty()) {
            keys.comment = unescapeDesktop(value);
        } else if (key == "X-AppImage-Version" && keys.version.isEmpty()) {
            keys.version = unescapeDesktop(value);
        } else if (key == "Terminal") {
            keys.terminal = value == "true";
        }
    }
    return keys;
}

/// The format of an icon by its first bytes; "" for anything that is not one of these.
QByteArray iconFormat(const QByteArray &bytes)
{
    if (bytes.startsWith("\x89PNG\r\n\x1a\n")) {
        return QByteArrayLiteral("png");
    }
    if (bytes.startsWith("\xff\xd8\xff")) {
        return QByteArrayLiteral("jpeg");
    }
    if (bytes.startsWith(QByteArrayView("\0\0\1\0", 4))) {
        return QByteArrayLiteral("ico");
    }
    if (bytes.startsWith("/* XPM")) {
        return QByteArrayLiteral("xpm");
    }
    if (bytes.startsWith("\x1f\x8b")) {
        return QByteArrayLiteral("svgz");
    }
    QByteArray head = bytes.left(256);
    if (head.startsWith("\xef\xbb\xbf")) {
        head.remove(0, 3);
    }
    return head.trimmed().startsWith('<') ? QByteArrayLiteral("svg") : QByteArray();
}

/// The reader of one of Qt's own image plugins ("qico", "qjpeg", "qsvg"), nullptr when it is not installed.
std::unique_ptr<QImageIOHandler> pluginHandler(const QString &plugin, const QByteArray &format, QIODevice *device)
{
    for (const QString &dir : std::as_const(s_pluginPaths)) {
        QPluginLoader loader(dir + QStringLiteral("/imageformats/lib") + plugin + QStringLiteral(".so"));
        if (auto *factory = qobject_cast<QImageIOPlugin *>(loader.instance())) {
            return std::unique_ptr<QImageIOHandler>(factory->create(device, format));
        }
    }
    return nullptr;
}

/// Decodes an icon (largest image of a multi-image file), refusing huge sources. Empty on failure.
QImage decodeIcon(const QByteArray &bytes)
{
    const QByteArray format = iconFormat(bytes);
    if (format.isEmpty()) {
        return {};
    }
    QBuffer buffer;
    buffer.setData(bytes);
    buffer.open(QIODevice::ReadOnly);
    auto sideOk = [](const QSize &s) {
        return !s.isValid() || (s.width() <= kMaxSourceSide && s.height() <= kMaxSourceSide);
    };
    if (format == "png" || format == "xpm") {
        QImageReader reader(&buffer, format);
        reader.setAutoDetectImageFormat(false);
        return sideOk(reader.size()) ? reader.read() : QImage();
    }
    const bool svg = format.startsWith("svg");
    const std::unique_ptr<QImageIOHandler> handler =
        pluginHandler(svg ? QStringLiteral("qsvg") : (format == "ico" ? QStringLiteral("qico") : QStringLiteral("qjpeg")), format, &buffer);
    if (!handler || !handler->canRead()) {
        return {};
    }
    auto size = [&handler] {
        return handler->option(QImageIOHandler::Size).toSize();
    };
    QImage best;
    if (svg) {
        const QSize natural = size();
        handler->setOption(QImageIOHandler::ScaledSize,
                           natural.isValid() && !natural.isEmpty() ? natural.scaled(kMaxIconSide, kMaxIconSide, Qt::KeepAspectRatio)
                                                                   : QSize(kMaxIconSide, kMaxIconSide));
        return handler->read(&best) ? best : QImage();
    }
    const int count = std::min(handler->imageCount(), kMaxIcoImages);
    if (count <= 1) {
        return sideOk(size()) && handler->read(&best) ? best : QImage();
    }
    // Several images (.ico): the largest; of equally large ones the one with the most colours.
    auto colourBits = [&bytes](int i) {
        const qsizetype off = 6 + 16 * qsizetype(i) + 6; // wBitCount of the directory entry
        return off + 2 <= bytes.size() ? quint8(bytes[off]) | (quint8(bytes[off + 1]) << 8) : 0;
    };
    int bestBits = 0;
    for (int i = 0; i < count; ++i) {
        QImage img;
        if (!handler->jumpToImage(i) || !sideOk(size()) || !handler->read(&img) || img.isNull()) {
            continue;
        }
        const qint64 area = qint64(img.width()) * img.height();
        const qint64 bestArea = qint64(best.width()) * best.height();
        if (area > bestArea || (area == bestArea && colourBits(i) > bestBits)) {
            best = img;
            bestBits = colourBits(i);
        }
    }
    return best;
}

/// Scales to ≤ 256 px and writes <outBase>.png. Returns the longest side written, 0 when nothing was.
int writeIcon(const QImage &source, const QString &outBase, bool *ioError)
{
    if (source.isNull() || source.width() > kMaxSourceSide || source.height() > kMaxSourceSide) {
        return 0;
    }
    QImage img = source.convertToFormat(QImage::Format_ARGB32);
    if (img.width() > kMaxIconSide || img.height() > kMaxIconSide) {
        img = img.scaled(kMaxIconSide, kMaxIconSide, Qt::KeepAspectRatio, Qt::SmoothTransformation);
    }
    QByteArray png;
    QBuffer buffer(&png);
    buffer.open(QIODevice::WriteOnly);
    QImageWriter writer(&buffer, "png");
    if (!writer.write(img)) {
        return 0;
    }
    if (!writeNew(outBase + QStringLiteral(".png"), png)) {
        *ioError = true;
        return 0;
    }
    return std::max(img.width(), img.height());
}

QString compressionName(int c)
{
    switch (c) {
    case 0:
        return {};
    case 1:
        return QStringLiteral("gzip");
    case 2:
        return QStringLiteral("lzma");
    case 3:
        return QStringLiteral("lzo");
    case 4:
        return QStringLiteral("xz");
    case 5:
        return QStringLiteral("lz4");
    case 6:
        return QStringLiteral("zstd");
    default:
        return QStringLiteral("unknown");
    }
}

/// Runs a trusted tool with a deadline; stdout capped at maxBytes (more → nullopt). A non-zero exit
/// code counts as failure unless anyExit (`unsquashfs -version` exits 1 after printing the version).
std::optional<QByteArray> runTool(const QString &program, const QStringList &args, qint64 maxBytes, bool anyExit = false)
{
    QProcess p;
    p.setProcessChannelMode(QProcess::SeparateChannels);
    p.setStandardInputFile(QProcess::nullDevice());
    p.setStandardErrorFile(QProcess::nullDevice());
    p.start(program, args, QIODevice::ReadOnly);
    if (!p.waitForStarted(kToolTimeoutMs)) {
        return std::nullopt;
    }
    QByteArray out;
    QElapsedTimer timer;
    timer.start();
    while (p.state() != QProcess::NotRunning) {
        const qint64 left = kToolTimeoutMs - timer.elapsed();
        if (left <= 0) {
            p.kill();
            p.waitForFinished(1000);
            return std::nullopt;
        }
        p.waitForReadyRead(int(std::min<qint64>(left, 200)));
        out += p.readAllStandardOutput();
        if (out.size() > maxBytes) {
            p.kill();
            p.waitForFinished(1000);
            return std::nullopt;
        }
    }
    out += p.readAllStandardOutput();
    if (out.size() > maxBytes || p.exitStatus() != QProcess::NormalExit || (!anyExit && p.exitCode() != 0)) {
        return std::nullopt;
    }
    return out;
}

/// unsquashfs ≥ 4.5 on PATH (`-cat` exists since 4.5), or "".
QString usableUnsquashfs()
{
    const QString tool = QStandardPaths::findExecutable(QStringLiteral("unsquashfs"));
    if (tool.isEmpty()) {
        return {};
    }
    const std::optional<QByteArray> out = runTool(tool, {QStringLiteral("-version")}, 64 * 1024, true);
    if (!out) {
        return {};
    }
    static const QRegularExpression re(QStringLiteral("unsquashfs version (\\d+)\\.(\\d+)"));
    const QRegularExpressionMatch m = re.match(QString::fromUtf8(*out));
    if (!m.hasMatch()) {
        return {};
    }
    const int major = m.captured(1).toInt();
    const int minor = m.captured(2).toInt();
    return (major > 4 || (major == 4 && minor >= 5)) ? tool : QString();
}

struct Fallback {
    QByteArray desktop, icon;
    QString desktopName;
};

std::optional<Fallback> unsquashfsFallback(const QString &file, qint64 offset)
{
    const QString tool = usableUnsquashfs();
    if (tool.isEmpty()) {
        return std::nullopt;
    }
    const QString off = QString::number(offset);
    const std::optional<QByteArray> listing = runTool(tool, {QStringLiteral("-p"), QStringLiteral("1"), QStringLiteral("-o"), off, QStringLiteral("-l"), file}, kMaxListing);
    if (!listing) {
        return std::nullopt;
    }
    QStringList root;
    for (const QByteArray &line : listing->split('\n')) {
        const QString l = QString::fromUtf8(line.trimmed());
        if (!l.startsWith(QLatin1String("squashfs-root/"))) {
            continue;
        }
        const QString name = l.mid(14);
        if (name.isEmpty() || name.contains(QLatin1Char('/')) || name.contains(QRegularExpression(QStringLiteral("[*?\\[\\]\\\\]")))) {
            continue;
        }
        root.append(name);
    }
    root.sort();
    Fallback fb;
    for (const QString &name : std::as_const(root)) {
        if (name.endsWith(QLatin1String(".desktop")) && !name.startsWith(QLatin1Char('.'))) {
            const std::optional<QByteArray> bytes = runTool(tool, {QStringLiteral("-p"), QStringLiteral("1"), QStringLiteral("-o"), off, QStringLiteral("-cat"), file, name}, kMaxDesktop);
            if (bytes && !bytes->isEmpty()) {
                fb.desktop = *bytes;
                fb.desktopName = name;
                break;
            }
        }
    }
    if (root.contains(QLatin1String(".DirIcon"))) {
        const std::optional<QByteArray> icon = runTool(tool, {QStringLiteral("-p"), QStringLiteral("1"), QStringLiteral("-o"), off, QStringLiteral("-cat"), file, QStringLiteral(".DirIcon")}, kMaxIcon);
        if (icon) {
            fb.icon = *icon;
        }
    }
    return fb;
}

int finish(QJsonObject json, const QString &outBase)
{
    json.insert(QStringLiteral("v"), 1);
    json.insert(QStringLiteral("extractor"), SLB::kExtractorVersion);
    const QByteArray text = QJsonDocument(json).toJson(QJsonDocument::Compact) + '\n';
    if (!writeNew(outBase + QStringLiteral(".json"), text)) {
        fail("cannot write", outBase + QStringLiteral(".json"));
        return kExitUsage;
    }
    std::fwrite(text.constData(), 1, size_t(text.size()), stdout);
    return kExitOk;
}

QJsonObject baseJson(const QString &kind)
{
    return QJsonObject{
        {QStringLiteral("kind"), kind},
        {QStringLiteral("name"), QString()},
        {QStringLiteral("comment"), QString()},
        {QStringLiteral("version"), QString()},
        {QStringLiteral("terminal"), false},
        {QStringLiteral("icon"), false},
        {QStringLiteral("iconSize"), 0},
        {QStringLiteral("desktop"), false},
        {QStringLiteral("updateInfo"), QString()},
        {QStringLiteral("compression"), QString()},
        {QStringLiteral("truncated"), false},
        {QStringLiteral("runtime"), QString()},
        {QStringLiteral("needsLibfuse2"), false},
        {QStringLiteral("peSubsystem"), QString()},
        {QStringLiteral("error"), QString()},
    };
}

int extractAppImage(QFile &file, const QString &path, const QString &outBase)
{
    using namespace SLB::Formats;
    const AppImageInfo info = inspectAppImage(file);
    if (info.type != 2) {
        fail("not an AppImage of type 2");
        return kExitUnsupported;
    }
    if (info.squashfsOffset < 0) {
        fail("no squashfs image found");
        return kExitParse;
    }
    QJsonObject json = baseJson(QStringLiteral("appimage"));
    json.insert(QStringLiteral("updateInfo"), info.updateInfo);
    json.insert(QStringLiteral("compression"), compressionName(info.compression));
    json.insert(QStringLiteral("truncated"), info.truncated);
    json.insert(QStringLiteral("runtime"), info.runtime);
    json.insert(QStringLiteral("needsLibfuse2"), info.needsLibfuse2);

    AppImageMeta meta = extractAppImageMeta(file, info);
    QString error;
    if (meta.error == QLatin1String("unsupported-compression")) {
        const std::optional<Fallback> fb = unsquashfsFallback(path, info.squashfsOffset);
        if (fb) {
            meta.desktopFile = fb->desktop;
            meta.desktopName = fb->desktopName;
            meta.icon = fb->icon;
        } else {
            error = meta.error;
        }
    } else if (!meta.error.isEmpty()) {
        fail("cannot read the squashfs image", meta.error);
        return kExitParse;
    }

    bool ioError = false;
    if (!meta.desktopFile.isEmpty() && meta.desktopFile.size() <= kMaxDesktop) {
        if (!writeNew(outBase + QStringLiteral(".desktop"), meta.desktopFile)) {
            fail("cannot write", outBase + QStringLiteral(".desktop"));
            return kExitUsage;
        }
        const DesktopKeys keys = parseDesktop(meta.desktopFile);
        json.insert(QStringLiteral("desktop"), true);
        json.insert(QStringLiteral("name"), keys.name);
        json.insert(QStringLiteral("comment"), keys.comment);
        json.insert(QStringLiteral("version"), keys.version);
        json.insert(QStringLiteral("terminal"), keys.terminal);
    }
    const int side = writeIcon(decodeIcon(meta.icon), outBase, &ioError);
    if (ioError) {
        fail("cannot write", outBase + QStringLiteral(".png"));
        return kExitUsage;
    }
    json.insert(QStringLiteral("icon"), side > 0);
    json.insert(QStringLiteral("iconSize"), side);
    json.insert(QStringLiteral("error"), error);
    return finish(json, outBase);
}

int extractPe(QFile &file, const QString &outBase)
{
    using namespace SLB::Formats;
    const PeInfo info = readPe(file);
    if (!info.valid) {
        fail("not a valid PE file");
        return kExitParse;
    }
    QJsonObject json = baseJson(QStringLiteral("exe"));
    json.insert(QStringLiteral("peSubsystem"),
                info.subsystem == PeInfo::Subsystem::Gui ? QStringLiteral("gui")
                                                         : (info.subsystem == PeInfo::Subsystem::Console ? QStringLiteral("console") : QString()));
    bool ioError = false;
    const QByteArray ico = extractPeIcon(file);
    const int side = writeIcon(decodeIcon(ico), outBase, &ioError);
    if (ioError) {
        fail("cannot write", outBase + QStringLiteral(".png"));
        return kExitUsage;
    }
    json.insert(QStringLiteral("icon"), side > 0);
    json.insert(QStringLiteral("iconSize"), side);
    return finish(json, outBase);
}

int extract(const QString &path, const QString &outBase)
{
    std::unique_ptr<QFile> file = openInput(path);
    if (!file) {
        fail("cannot open a regular file", path);
        return kExitParse;
    }
    const QByteArray head = file->read(64);
    if (head.startsWith("\x7f" "ELF")) {
        return extractAppImage(*file, path, outBase);
    }
    if (head.startsWith("MZ")) {
        return extractPe(*file, outBase);
    }
    fail("unsupported kind", path);
    return kExitUnsupported;
}

int digest(const QString &path)
{
    using namespace SLB::Formats;
    std::unique_ptr<QFile> file = openInput(path);
    if (!file) {
        fail("cannot open a regular file", path);
        return kExitParse;
    }
    const AppImageInfo info = inspectAppImage(*file);
    if (info.type != 2) {
        fail("not an AppImage of type 2", path);
        return kExitParse;
    }
    QJsonObject json{{QStringLiteral("signed"), info.signedSections},
                     {QStringLiteral("digest"), QString()},
                     {QStringLiteral("signature"), QString()},
                     {QStringLiteral("key"), QString()}};
    if (info.signedSections) {
        allowCpu(appImageDigestSeconds(file->size()));
        const QString hex = appImageSignedDigest(*file, info);
        if (hex.isEmpty()) {
            fail("cannot read the file", path);
            return kExitParse;
        }
        json.insert(QStringLiteral("digest"), hex);
        json.insert(QStringLiteral("signature"), QString::fromUtf8(appImageSignature(*file, info)));
        json.insert(QStringLiteral("key"), QString::fromUtf8(appImageKey(*file, info)));
    }
    const QByteArray text = QJsonDocument(json).toJson(QJsonDocument::Compact) + '\n';
    std::fwrite(text.constData(), 1, size_t(text.size()), stdout);
    return kExitOk;
}

int usage()
{
    std::fprintf(stderr,
                 "usage: slb-probe --version\n"
                 "       slb-probe extract <file> <outBase>\n"
                 "       slb-probe digest <file>\n");
    return kExitUsage;
}
}

int main(int argc, char **argv)
{
    const bool digestMode = argc > 1 && std::strcmp(argv[1], "digest") == 0;
    setLimits(digestMode ? SLB::Formats::appImageDigestSeconds(std::numeric_limits<qint64>::max()) : kCpuSeconds);
    const QStringList args = [&] {
        QStringList list;
        for (int i = 1; i < argc; ++i) {
            list.append(QFile::decodeName(argv[i]));
        }
        return list;
    }();
    if (args == QStringList{QStringLiteral("--version")}) {
        std::printf("slb-probe %s %d\n", SLB_VERSION_STRING, SLB::kExtractorVersion);
        return kExitOk;
    }
    // Qt never sees the real arguments: a file name must not be taken for a Qt option.
    int qtArgc = 1;
    char *qtArgv[] = {argv[0], nullptr};
    if (args.size() == 2 && args.at(0) == QLatin1String("digest")) {
        QCoreApplication app(qtArgc, qtArgv);
        return digest(args.at(1));
    }
    if (args.size() == 3 && args.at(0) == QLatin1String("extract")) {
        qputenv("QT_QPA_PLATFORM", "offscreen");
        QGuiApplication app(qtArgc, qtArgv);
        s_pluginPaths = QCoreApplication::libraryPaths();
        QCoreApplication::setLibraryPaths({}); // from here on Qt finds no plugin (see "Icons" above)
        return extract(args.at(1), args.at(2));
    }
    return usage();
}
