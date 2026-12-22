// SPDX-License-Identifier: GPL-2.0-or-later
//
// See slbglobal.h. Defines the logging category and the module's private thread pools. This file
// is compiled into every Qt target that includes slbglobal.h (the core and shortcuts modules,
// slb-probe and the test libraries), so each shared object and executable has its own copy
// (hidden visibility keeps them apart).
//
// The pools are created on first use and deliberately never destroyed: a pool's destructor waits
// for its running jobs, and a folder walk stuck on a hung network mount would then block
// plasmashell's exit. Idle threads end after QThreadPool's expiry timeout.

#include "slbglobal.h"

#include <QThreadPool>

Q_LOGGING_CATEGORY(SLB_LOG, "io.github.cir0cuit.superlaunchbox", QtInfoMsg)

namespace SLB
{
namespace
{
QThreadPool *makePool(int maxThreads, const QString &name)
{
    auto *pool = new QThreadPool;
    pool->setObjectName(name);
    pool->setMaxThreadCount(maxThreads);
    return pool;
}
}

QThreadPool *scanPool()
{
    static QThreadPool *const pool = makePool(2, QStringLiteral("slb-scan"));
    return pool;
}

QThreadPool *workerPool()
{
    static QThreadPool *const pool = makePool(4, QStringLiteral("slb-worker"));
    return pool;
}
}
