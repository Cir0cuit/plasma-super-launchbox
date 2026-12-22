// SPDX-License-Identifier: GPL-2.0-or-later
//
// See krunnerservice.h. Implementation notes:
//
//  * The QDBusArgument layouts copy KRunner's private dbusutils_p.h: RemoteAction (sss),
//    RemoteImage (iiibiiay), RemoteMatch (sssida{sv}).
//  * Registration: registerObject is local; the bus name is requested with an asynchronous
//    org.freedesktop.DBus.RequestName (flag DO_NOT_QUEUE = 4) and released with an asynchronous
//    ReleaseName when the last instance goes. A failed request is retried once after 30 s. A reply
//    that arrives after the last instance went away releases the name at once.
//  * Match answers from the instances' models (ItemModel::match) and from memory caches only:
//    icon images are read once per file and kept (128 entries), so the only disk access is the
//    first use of an extracted icon file. Results of the current KRunner session are cached per
//    query string until Teardown or an instance change.
//  * Run accepts only ids Match returned in the last 10 minutes (at most 500 are remembered) and
//    hands every launch to LaunchboxInstance::requestLaunch, i.e. to the QML launch flow with its
//    confirmation, argument prompt, safety findings and authentication. Nothing is launched here.
//    krunnerrc is never written.
//
// Implementation choices:
//  * "fewer than 2 folded letters" counts every character of the folded tokens.
//  * `urls` is sent as a string list ("as", krunner1.xml); `subtext` of a file item is its path
//    with $HOME shown as "~".
//  * An unknown actionId in Run is ignored (debug message).

#include "krunnerservice.h"

#include <KLocalizedString>

#include <QCoreApplication>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QDateTime>
#include <QDir>
#include <QHash>
#include <QImage>
#include <QImageReader>
#include <QPointer>
#include <QRegularExpression>
#include <QSet>
#include <QTimer>
#include <QUrl>

#include <unistd.h>

#include <algorithm>

#include "itemmodel.h"
#include "launchboxinstance.h"
#include "slbglobal.h"
#include "toolprobe.h"

namespace SLB
{
QDBusArgument &operator<<(QDBusArgument &argument, const RemoteAction &action)
{
    argument.beginStructure();
    argument << action.id << action.text << action.iconName;
    argument.endStructure();
    return argument;
}

const QDBusArgument &operator>>(const QDBusArgument &argument, RemoteAction &action)
{
    argument.beginStructure();
    argument >> action.id >> action.text >> action.iconName;
    argument.endStructure();
    return argument;
}

QDBusArgument &operator<<(QDBusArgument &argument, const RemoteImage &image)
{
    argument.beginStructure();
    argument << image.width << image.height << image.rowStride << image.hasAlpha << image.bitsPerSample << image.channels << image.data;
    argument.endStructure();
    return argument;
}

const QDBusArgument &operator>>(const QDBusArgument &argument, RemoteImage &image)
{
    argument.beginStructure();
    argument >> image.width >> image.height >> image.rowStride >> image.hasAlpha >> image.bitsPerSample >> image.channels >> image.data;
    argument.endStructure();
    return argument;
}

QDBusArgument &operator<<(QDBusArgument &argument, const RemoteMatch &match)
{
    argument.beginStructure();
    argument << match.id << match.text << match.iconName << match.categoryRelevance << match.relevance << match.properties;
    argument.endStructure();
    return argument;
}

const QDBusArgument &operator>>(const QDBusArgument &argument, RemoteMatch &match)
{
    argument.beginStructure();
    argument >> match.id >> match.text >> match.iconName >> match.categoryRelevance >> match.relevance >> match.properties;
    argument.endStructure();
    return argument;
}

namespace
{
constexpr int kMinLetters = 2;
constexpr int kMaxMatches = 15;
constexpr int kMaxRemembered = 500;
constexpr qint64 kRememberMs = 10 * 60 * 1000;
constexpr qint64 kActivationTokenMs = 5000;
constexpr int kRetryMs = 30 * 1000;
constexpr int kIconSize = 48;
constexpr int kMaxCachedImages = 128;
constexpr uint kDoNotQueue = 4; // DBUS_NAME_FLAG_DO_NOT_QUEUE
constexpr uint kPrimaryOwner = 1; // DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER

KRunnerService *s_shared = nullptr;
KRunnerService *s_testShared = nullptr;

QDBusMessage busCall(const QString &method)
{
    return QDBusMessage::createMethodCall(QStringLiteral("org.freedesktop.DBus"),
                                          QStringLiteral("/org/freedesktop/DBus"),
                                          QStringLiteral("org.freedesktop.DBus"),
                                          method);
}

bool isThemeName(const QString &icon)
{
    return !icon.isEmpty() && !icon.contains(QLatin1Char('/')) && !icon.contains(QLatin1Char(':'));
}

QString homeShort(const QString &path)
{
    const QString home = QDir::homePath();
    if (!home.isEmpty() && home != QLatin1String("/") && (path == home || path.startsWith(home + QLatin1Char('/')))) {
        return QLatin1Char('~') + path.mid(home.size());
    }
    return path;
}

double rankRelevance(int rank, bool exact)
{
    if (exact) {
        return 1.0;
    }
    switch (rank) {
    case 0:
        return 0.9;
    case 1:
        return 0.8;
    case 2:
        return 0.6;
    default:
        return 0.4;
    }
}
}

struct KRunnerService::Private {
    KRunnerService *q = nullptr;
    QList<QPointer<LaunchboxInstance>> instances;
    bool metatypes = false;
    bool exported = false;
    bool registered = false;
    bool requesting = false;
    bool retried = false;
    QTimer retryTimer;
    QHash<QString, qint64> remembered; // match id → time returned
    QList<QString> rememberedOrder; // oldest first
    QString activationToken;
    qint64 activationTokenMs = 0;
    QHash<QString, RemoteMatches> sessionCache; // query → result of this KRunner session
    QHash<QString, RemoteImage> images; // icon file → scaled image
    QList<QString> imageOrder;

    void setRegistered(bool value)
    {
        if (registered != value) {
            registered = value;
            Q_EMIT q->registeredChanged();
        }
    }

    void prune()
    {
        instances.removeIf([](const QPointer<LaunchboxInstance> &p) {
            return !p;
        });
    }

    QList<LaunchboxInstance *> served() const
    {
        QList<LaunchboxInstance *> list;
        for (const QPointer<LaunchboxInstance> &p : instances) {
            if (p && p->ready() && p->krunnerEnabled() && !p->pendingRemoval() && p->model()) {
                list.append(p.data());
            }
        }
        return list;
    }

    void ensureMetatypes()
    {
        if (metatypes) {
            return;
        }
        metatypes = true;
        qDBusRegisterMetaType<RemoteAction>();
        qDBusRegisterMetaType<RemoteActions>();
        qDBusRegisterMetaType<RemoteImage>();
        qDBusRegisterMetaType<RemoteMatch>();
        qDBusRegisterMetaType<RemoteMatches>();
    }

    void registerOnBus()
    {
        ensureMetatypes();
        QDBusConnection bus = QDBusConnection::sessionBus();
        if (!exported) {
            exported = bus.registerObject(KRunnerService::objectPath(), q, QDBusConnection::ExportAllSlots);
            if (!exported) {
                qCWarning(SLB_LOG) << "KRunner: cannot export" << KRunnerService::objectPath();
                return;
            }
        }
        if (registered || requesting) {
            return;
        }
        requesting = true;
        QDBusMessage call = busCall(QStringLiteral("RequestName"));
        call << KRunnerService::serviceName() << kDoNotQueue;
        auto *watcher = new QDBusPendingCallWatcher(bus.asyncCall(call), q);
        QObject::connect(watcher, &QDBusPendingCallWatcher::finished, q, [this](QDBusPendingCallWatcher *w) {
            w->deleteLater();
            requesting = false;
            const QDBusPendingReply<uint> reply = *w;
            const bool owned = !reply.isError() && reply.value() == kPrimaryOwner;
            prune();
            if (instances.isEmpty()) {
                // The last instance went away while the request was in flight.
                if (owned) {
                    releaseName();
                }
                return;
            }
            if (owned) {
                setRegistered(true);
                return;
            }
            qCWarning(SLB_LOG) << "KRunner: cannot own" << KRunnerService::serviceName() << (reply.isError() ? reply.error().message() : QString());
            if (!retried) {
                retried = true;
                retryTimer.start(slbInterval(kRetryMs));
            }
        });
    }

    void releaseName()
    {
        QDBusConnection bus = QDBusConnection::sessionBus();
        QDBusMessage call = busCall(QStringLiteral("ReleaseName"));
        call << KRunnerService::serviceName();
        auto *watcher = new QDBusPendingCallWatcher(bus.asyncCall(call), q);
        QObject::connect(watcher, &QDBusPendingCallWatcher::finished, watcher, &QObject::deleteLater);
    }

    void unregisterFromBus()
    {
        retryTimer.stop();
        if (registered) {
            releaseName();
        }
        if (exported) {
            QDBusConnection::sessionBus().unregisterObject(KRunnerService::objectPath());
            exported = false;
        }
        sessionCache.clear();
        setRegistered(false);
    }

    void remember(const QString &id, qint64 now)
    {
        if (remembered.contains(id)) {
            rememberedOrder.removeOne(id);
        }
        remembered.insert(id, now);
        rememberedOrder.append(id);
        while (!rememberedOrder.isEmpty()
               && (rememberedOrder.size() > kMaxRemembered || now - remembered.value(rememberedOrder.first()) > kRememberMs)) {
            remembered.remove(rememberedOrder.takeFirst());
        }
    }

    bool isRemembered(const QString &id, qint64 now) const
    {
        const auto it = remembered.constFind(id);
        return it != remembered.cend() && now - it.value() <= kRememberMs;
    }

    std::optional<RemoteImage> imageFor(const QString &source)
    {
        QString path = source;
        if (path.startsWith(QLatin1String("file:"))) {
            path = QUrl(source).toLocalFile();
        }
        if (!path.startsWith(QLatin1Char('/'))) {
            return std::nullopt;
        }
        const auto cached = images.constFind(path);
        if (cached != images.cend()) {
            return cached.value();
        }
        QImageReader reader(path);
        reader.setScaledSize(QSize(kIconSize, kIconSize));
        QImage image = reader.read();
        if (image.isNull()) {
            return std::nullopt;
        }
        image = image.convertToFormat(QImage::Format_RGBA8888);
        RemoteImage remote;
        remote.width = image.width();
        remote.height = image.height();
        remote.rowStride = int(image.bytesPerLine());
        remote.hasAlpha = true;
        remote.bitsPerSample = 8;
        remote.channels = 4;
        remote.data = QByteArray(reinterpret_cast<const char *>(image.constBits()), image.sizeInBytes());
        images.insert(path, remote);
        imageOrder.append(path);
        while (imageOrder.size() > kMaxCachedImages) {
            images.remove(imageOrder.takeFirst());
        }
        return remote;
    }

    /// The per-match actions.
    static QStringList actionsFor(const ItemModel *model, int row, const ToolSnapshot &tools)
    {
        const QModelIndex index = model->index(row, 0);
        const QString kind = index.data(ItemModel::KindRole).toString();
        const bool chain = index.data(ItemModel::IsChainRole).toBool();
        const bool link = index.data(ItemModel::IsLinkRole).toBool();
        const bool flatpak = kind == QLatin1String("flatpak") || kind == QLatin1String("flatpakref");
        const bool special = chain || link || flatpak;
        QStringList actions;
        if (index.data(ItemModel::ModeRole).toString() != QLatin1String("terminal") && !special) {
            actions.append(QStringLiteral("terminal"));
        }
        if (!index.data(ItemModel::RootRole).toBool() && !special && tools.helperInstalled && tools.policyInstalled) {
            static const QStringList methods = {QStringLiteral("pkexec"), QStringLiteral("sudo"), QStringLiteral("kdesu"), QStringLiteral("run0")};
            const bool any = std::any_of(methods.cbegin(), methods.cend(), [&tools](const QString &m) {
                return tools.elevationAvailable(m);
            });
            if (any) {
                actions.append(QStringLiteral("root"));
            }
        }
        if (!chain) {
            actions.append(QStringLiteral("folder"));
        }
        if (index.data(ItemModel::RunCountRole).toInt() > 0) {
            actions.append(QStringLiteral("log"));
        }
        return actions;
    }
};

KRunnerService *KRunnerService::shared()
{
    if (s_testShared) {
        return s_testShared;
    }
    if (!s_shared) {
        s_shared = new KRunnerService(QCoreApplication::instance());
    }
    return s_shared;
}

KRunnerService::KRunnerService(QObject *parent)
    : QObject(parent)
    , d(std::make_unique<Private>())
{
    d->q = this;
    d->retryTimer.setSingleShot(true);
    connect(&d->retryTimer, &QTimer::timeout, this, [this]() {
        d->prune();
        if (!d->instances.isEmpty()) {
            d->registerOnBus();
        }
    });
}

KRunnerService::~KRunnerService()
{
    if (d->registered) {
        QDBusMessage release = busCall(QStringLiteral("ReleaseName"));
        release << serviceName();
        QDBusConnection::sessionBus().send(release); // no reply needed
    }
    if (d->exported) {
        QDBusConnection::sessionBus().unregisterObject(objectPath());
    }
    if (s_shared == this) {
        s_shared = nullptr;
    }
    if (s_testShared == this) {
        s_testShared = nullptr;
    }
}

void KRunnerService::setSharedForTesting(KRunnerService *s)
{
    s_testShared = s;
}

QString KRunnerService::serviceName()
{
    return QStringLiteral("io.github.cir0cuit.superlaunchbox.runner.pid%1").arg(qint64(::getpid()));
}

QString KRunnerService::objectPath()
{
    return QStringLiteral("/runner");
}

void KRunnerService::addInstance(LaunchboxInstance *inst)
{
    if (!inst) {
        return;
    }
    d->prune();
    for (const QPointer<LaunchboxInstance> &p : std::as_const(d->instances)) {
        if (p == inst) {
            return;
        }
    }
    d->instances.append(inst);
    d->sessionCache.clear();
    connect(inst, &QObject::destroyed, this, [this]() {
        d->prune();
        d->sessionCache.clear();
        if (d->instances.isEmpty()) {
            d->unregisterFromBus();
        }
    });
    d->registerOnBus();
}

void KRunnerService::removeInstance(LaunchboxInstance *inst)
{
    d->instances.removeIf([inst](const QPointer<LaunchboxInstance> &p) {
        return !p || p == inst;
    });
    if (inst) {
        disconnect(inst, &QObject::destroyed, this, nullptr);
    }
    d->sessionCache.clear();
    if (d->instances.isEmpty()) {
        d->unregisterFromBus();
    }
}

bool KRunnerService::registered() const
{
    return d->registered && d->exported;
}

RemoteMatches KRunnerService::matchesFor(const QString &query)
{
    const QStringList tokens = Match::tokens(query);
    int letters = 0;
    for (const QString &t : tokens) {
        letters += int(t.size());
    }
    if (letters < kMinLetters) {
        return {};
    }
    const QList<LaunchboxInstance *> served = d->served();
    if (served.isEmpty()) {
        return {};
    }
    const ToolSnapshot tools = ToolProbe::shared()->snapshot();

    struct Hit {
        LaunchboxInstance *inst;
        int row;
        int rank;
        bool exact;
        QString key;
        QString name;
        int runCount;
    };
    QList<Hit> hits;
    QSet<QString> seen;
    for (LaunchboxInstance *inst : served) {
        ItemModel *model = inst->model();
        const QList<ItemModel::MatchHit> found = model->match(tokens, kMaxMatches);
        for (const ItemModel::MatchHit &h : found) {
            const QModelIndex index = model->index(h.row, 0);
            const QString key = index.data(ItemModel::KeyRole).toString();
            if (key.isEmpty() || seen.contains(key)) {
                continue; // first instance wins
            }
            seen.insert(key);
            hits.append({inst, h.row, h.rank, h.exact, key, index.data(ItemModel::NameRole).toString(), index.data(ItemModel::RunCountRole).toInt()});
        }
    }
    std::stable_sort(hits.begin(), hits.end(), [](const Hit &a, const Hit &b) {
        const int ra = a.exact ? -1 : a.rank;
        const int rb = b.exact ? -1 : b.rank;
        if (ra != rb) {
            return ra < rb;
        }
        if (a.runCount != b.runCount) {
            return a.runCount > b.runCount;
        }
        return a.name.localeAwareCompare(b.name) < 0;
    });
    if (hits.size() > kMaxMatches) {
        hits.resize(kMaxMatches);
    }

    const bool several = served.size() > 1;
    RemoteMatches matches;
    for (const Hit &h : std::as_const(hits)) {
        ItemModel *model = h.inst->model();
        const QModelIndex index = model->index(h.row, 0);
        const bool chain = index.data(ItemModel::IsChainRole).toBool();
        const QString path = index.data(ItemModel::PathRole).toString();
        const int count = model->stats(h.key).count;

        RemoteMatch m;
        m.id = h.inst->instanceToken() + QLatin1Char('/') + index.data(ItemModel::ItemIdRole).toString();
        m.text = h.name;
        const QString icon = index.data(ItemModel::IconSourceRole).toString();
        if (isThemeName(icon)) {
            m.iconName = icon;
        } else if (const std::optional<RemoteImage> image = d->imageFor(icon)) {
            m.properties.insert(QStringLiteral("icon-data"), QVariant::fromValue(*image));
        } else {
            m.iconName = index.data(ItemModel::IconFallbackRole).toString();
        }
        m.categoryRelevance = (h.rank == 0 || h.exact) ? 70 : 50;
        m.relevance = rankRelevance(h.rank, h.exact) + double(std::min(count, 50)) / 1000.0;
        QString subtext = chain ? i18np("Chain of %1 item", "Chain of %1 items", index.data(ItemModel::ChainStepsRole).toInt()) : homeShort(path);
        if (several) {
            subtext += QStringLiteral(" — ") + h.inst->title();
        }
        m.properties.insert(QStringLiteral("category"), i18n("Super Launchbox"));
        m.properties.insert(QStringLiteral("subtext"), subtext);
        if (!chain && !path.isEmpty()) {
            m.properties.insert(QStringLiteral("urls"), QStringList{QUrl::fromLocalFile(path).toString()});
        }
        // Always sent, also when empty: omitting it would show every action (krunner1.xml).
        m.properties.insert(QStringLiteral("actions"), Private::actionsFor(model, h.row, tools));
        matches.append(m);
    }
    return matches;
}

QVariantMap KRunnerService::Config()
{
    return {{QStringLiteral("MinLetterCount"), kMinLetters}};
}

RemoteActions KRunnerService::Actions()
{
    return {
        {QStringLiteral("terminal"), i18nc("@action KRunner", "Run in Terminal"), QStringLiteral("utilities-terminal")},
        {QStringLiteral("root"), i18nc("@action KRunner", "Run as Administrator"), QStringLiteral("dialog-password")},
        {QStringLiteral("folder"), i18nc("@action KRunner", "Open Containing Folder"), QStringLiteral("document-open-folder")},
        {QStringLiteral("log"), i18nc("@action KRunner", "Show Output"), QStringLiteral("view-list-text")},
    };
}

RemoteMatches KRunnerService::Match(const QString &query)
{
    RemoteMatches matches;
    const auto cached = d->sessionCache.constFind(query);
    if (cached != d->sessionCache.cend()) {
        matches = cached.value();
    } else {
        matches = matchesFor(query);
        d->sessionCache.insert(query, matches);
    }
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    for (const RemoteMatch &m : std::as_const(matches)) {
        d->remember(m.id, now);
    }
    return matches;
}

void KRunnerService::Run(const QString &matchId, const QString &actionId)
{
    const qint64 now = QDateTime::currentMSecsSinceEpoch();
    if (!d->isRemembered(matchId, now)) {
        qCDebug(SLB_LOG) << "KRunner: ignoring Run for an id that was not returned by Match";
        return;
    }
    static const QRegularExpression re(QStringLiteral("^([a-z0-9]{8})/([0-9a-f]{12})$"));
    const QRegularExpressionMatch parts = re.match(matchId);
    if (!parts.hasMatch()) {
        return;
    }
    LaunchboxInstance *inst = nullptr;
    for (LaunchboxInstance *candidate : d->served()) {
        if (candidate->instanceToken() == parts.captured(1)) {
            inst = candidate;
            break;
        }
    }
    if (!inst) {
        return;
    }
    const QString key = inst->model()->keyForItemId(parts.captured(2));
    if (key.isEmpty()) {
        return; // the item is gone
    }
    QVariantMap options{{QStringLiteral("source"), QStringLiteral("krunner")}};
    if (!d->activationToken.isEmpty() && now - d->activationTokenMs <= kActivationTokenMs) {
        options.insert(QStringLiteral("activationToken"), d->activationToken);
    }
    d->activationToken.clear();
    d->activationTokenMs = 0;

    if (actionId.isEmpty()) {
        inst->requestLaunch(key, options);
    } else if (actionId == QLatin1String("terminal")) {
        options.insert(QStringLiteral("adhoc"), QVariantMap{{QStringLiteral("runMode"), QStringLiteral("terminal")}});
        inst->requestLaunch(key, options);
    } else if (actionId == QLatin1String("root")) {
        options.insert(QStringLiteral("adhoc"), QVariantMap{{QStringLiteral("runAsRoot"), true}});
        inst->requestLaunch(key, options);
    } else if (actionId == QLatin1String("folder")) {
        inst->openContainingFolder(key);
    } else if (actionId == QLatin1String("log")) {
        inst->showLog(key, QString());
    } else {
        qCDebug(SLB_LOG) << "KRunner: unknown action" << actionId;
    }
}

void KRunnerService::SetActivationToken(const QString &token)
{
    d->activationToken = token;
    d->activationTokenMs = QDateTime::currentMSecsSinceEpoch();
}

void KRunnerService::Teardown()
{
    d->activationToken.clear();
    d->activationTokenMs = 0;
    d->sessionCache.clear();
}
}
