// SPDX-License-Identifier: GPL-2.0-or-later
//
// tst_helper_session: slbhelper::Session with a FakeRunner and FakeFs.
//
//  * Session::run() in a thread on one end of a socketpair: the message sequence, the CHECK order,
//    STARTED/EXIT (main exit + empty cgroup, early systemd-run failure), stop, BYE, EOF, protocol
//    errors, idle limit, output bound, no systemd, tty exit codes, the LaunchRequest built from
//    the messages (env, limits, unit name).
//  * handleLine()/takeOutgoing() without a channel: every field rule of the messages.
//  * The passwordless copy (approve.h) starts only approved items — exact match, a changed
//    hash, arguments, environment, folder, limits or window flag (S45 with the field), not approved
//    (S44), files the user can change (S45 "protection" / S44) —, the mode file (missing or unsafe →
//    approved, "any" → everything), --approve sessions (APPROVED, the record, replacement by key,
//    S46 for unprotected programs, runners and interpreters, S34), removal, and a TERM with a path.
//  * Runners that are scripts themselves (their own "#!" lines), programs and folders on a network
//    or FUSE file system (S08: a warning with a password, never approved), a group named like the
//    user that has another member, names that break or reorder a line, and the systemd-run argv (no
//    expansion of "$" words).
//  * The pure adopt decisions of adopt.h (who may adopt what, with and without a POSIX ACL, the
//    copy's mode) with stat values a root helper would see, such as /etc/shadow, which the
//    unprivileged test helper cannot open.
//
// FakeFs describes ownership and modes; the item files exist for real in a temporary directory
// (the checks open and hash them), mirrored into the FakeFs at the same paths.

#include <QElapsedTimer>
#include <QFile>
#include <QObject>
#include <QProcess>
#include <QTemporaryDir>
#include <QTest>

#include <algorithm>
#include <atomic>
#include <fcntl.h>
#include <poll.h>
#include <grp.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <thread>
#include <unistd.h>

#include "adopt.h"
#include "approvals.h"
#include "approve.h"
#include "elfload.h"
#include "fakefs.h"
#include "fakerunner.h"
#include "pathcheck.h"
#include "protocol.h"
#include "session.h"
#include "sudoers.h"

using namespace slbhelper;
using SLB::Test::FakeFs;
using SLB::Test::FakeRunner;
using slbproto::b64decode;
using slbproto::b64encode;
using slbproto::Message;

namespace
{
constexpr unsigned U = 1000;
constexpr unsigned NoPrivateGid = 4000000; // a gid without a name: never the private group
const std::string kSuffix0 = "k3m9x2qa_6b1f0e2a9c44-0f3c9a1b2c3d4e5f";
const std::string kSuffix1 = "k3m9x2qa_77aa00bb11cc-1111222233334444";
const std::string kUnit0 = "superlaunchbox-tester-" + kSuffix0;

Invoker tester()
{
    Invoker who;
    who.uid = U;
    who.gid = NoPrivateGid;
    who.name = "tester";
    who.home = "/home/tester";
    who.unitUser = "tester";
    who.source = "PKEXEC_UID";
    return who;
}

CommandLine cmdFor(const std::vector<ItemArgs> &items, bool tty = false)
{
    CommandLine c;
    c.method = "pkexec";
    c.channel = "/run/user/1000/superlaunchbox/root-0123456789abcdef.sock";
    c.items = items;
    c.tty = tty;
    for (std::size_t i = 0; i < c.items.size(); ++i) {
        c.items[i].index = static_cast<int>(i);
    }
    return c;
}

ItemArgs direct(const std::string &path)
{
    ItemArgs a;
    a.argv = {path};
    return a;
}

std::string line(const std::string &verb, const std::vector<std::string> &fields)
{
    std::string l = slbproto::formatLine(Message{verb, fields});
    l.pop_back();
    return l;
}

QString describe(const Message &m)
{
    QStringList parts{QString::fromStdString(m.verb)};
    for (const std::string &f : m.fields) {
        parts << QString::fromStdString(f);
    }
    return parts.join(u' ');
}

// A minimal ELF image: one load segment holding everything, an optional PT_INTERP, and a dynamic
// section with DT_STRTAB/DT_STRSZ and the given DT_NEEDED, DT_RPATH and DT_RUNPATH strings.
std::string elfImage(const std::string &interp, const std::vector<std::string> &rpath, const std::vector<std::string> &runpath,
                     const std::vector<std::string> &needed, bool is64 = true, bool little = true)
{
    const std::size_t ehSize = is64 ? 64 : 52, phSize = is64 ? 56 : 32, dynSize = is64 ? 16 : 8, word = is64 ? 8 : 4;
    const std::uint64_t base = 0x400000;
    const std::size_t phnum = interp.empty() ? 2 : 3;
    std::string strtab(1, '\0');
    auto addString = [&strtab](const std::string &s) {
        const std::size_t at = strtab.size();
        strtab += s;
        strtab.push_back('\0');
        return at;
    };
    std::vector<std::pair<std::uint64_t, std::uint64_t>> dyn;
    for (const std::string &n : needed) {
        dyn.emplace_back(1, addString(n));
    }
    for (const std::string &r : rpath) {
        dyn.emplace_back(15, addString(r));
    }
    for (const std::string &r : runpath) {
        dyn.emplace_back(29, addString(r));
    }
    const std::size_t interpOff = ehSize + phnum * phSize;
    const std::size_t strOff = interpOff + (interp.empty() ? 0 : interp.size() + 1);
    std::size_t dynOff = strOff + strtab.size();
    dynOff = (dynOff + 7) / 8 * 8;
    dyn.emplace_back(5, base + strOff);
    dyn.emplace_back(10, strtab.size());
    dyn.emplace_back(0, 0);
    const std::size_t total = dynOff + dyn.size() * dynSize;
    std::string out(total, '\0');
    auto put = [&out, little](std::size_t at, std::uint64_t v, std::size_t len) {
        for (std::size_t i = 0; i < len; ++i) {
            out[at + (little ? i : len - 1 - i)] = static_cast<char>((v >> (8 * i)) & 0xff);
        }
    };
    out.replace(0, 4, "\x7f" "ELF");
    out[4] = is64 ? 2 : 1;
    out[5] = little ? 1 : 2;
    out[6] = 1;
    put(16, 2, 2); // ET_EXEC
    put(18, 62, 2);
    put(20, 1, 4);
    if (is64) {
        put(32, ehSize, 8); // e_phoff
        put(52, ehSize, 2);
        put(54, phSize, 2);
        put(56, phnum, 2);
    } else {
        put(28, ehSize, 4);
        put(40, ehSize, 2);
        put(42, phSize, 2);
        put(44, phnum, 2);
    }
    auto phdr = [&](std::size_t idx, std::uint32_t type, std::uint64_t off, std::uint64_t vaddr, std::uint64_t size) {
        const std::size_t at = ehSize + idx * phSize;
        put(at, type, 4);
        if (is64) {
            put(at + 8, off, 8);
            put(at + 16, vaddr, 8);
            put(at + 24, vaddr, 8);
            put(at + 32, size, 8);
            put(at + 40, size, 8);
        } else {
            put(at + 4, off, 4);
            put(at + 8, vaddr, 4);
            put(at + 12, vaddr, 4);
            put(at + 16, size, 4);
            put(at + 20, size, 4);
        }
    };
    std::size_t idx = 0;
    phdr(idx++, 1, 0, base, total);
    if (!interp.empty()) {
        phdr(idx++, 3, interpOff, base + interpOff, interp.size() + 1);
        out.replace(interpOff, interp.size(), interp);
    }
    phdr(idx++, 2, dynOff, base + dynOff, dyn.size() * dynSize);
    out.replace(strOff, strtab.size(), strtab);
    for (std::size_t i = 0; i < dyn.size(); ++i) {
        put(dynOff + i * dynSize, dyn[i].first, word);
        put(dynOff + i * dynSize + word, dyn[i].second, word);
    }
    return out;
}

// An ELF64 LE file put together piece by piece (the shapes elfImage cannot make): `slotCount` program
// header entries after the ELF header, then whatever is appended; headers are written by bytes().
struct ElfParts {
    struct Ph {
        std::uint32_t type;
        std::uint64_t offset, vaddr, filesz, memsz;
    };
    static constexpr std::uint64_t base = 0x400000;
    std::vector<Ph> ph;
    std::string data;
    std::uint64_t phoff = 64;

    explicit ElfParts(std::size_t slotCount)
        : data(64 + slotCount * 56, '\0')
    {
    }
    std::uint64_t append(const std::string &bytes, std::size_t align = 8)
    {
        data.resize((data.size() + align - 1) / align * align, '\0');
        const std::uint64_t at = data.size();
        data += bytes;
        return at;
    }
    static std::string word(std::uint64_t v)
    {
        std::string out(8, '\0');
        for (int i = 0; i < 8; ++i) {
            out[i] = static_cast<char>((v >> (8 * i)) & 0xff);
        }
        return out;
    }
    static std::string dyn(const std::vector<std::pair<std::uint64_t, std::uint64_t>> &entries)
    {
        std::string out;
        for (const auto &[tag, val] : entries) {
            out += word(tag) + word(val);
        }
        return out;
    }
    std::string bytes() const
    {
        std::string out = data;
        auto put = [&out](std::size_t at, std::uint64_t v, std::size_t len) {
            for (std::size_t i = 0; i < len; ++i) {
                out[at + i] = static_cast<char>((v >> (8 * i)) & 0xff);
            }
        };
        out.replace(0, 4, "\x7f" "ELF");
        out[4] = 2;
        out[5] = 1;
        out[6] = 1;
        put(16, 2, 2);
        put(18, 62, 2);
        put(20, 1, 4);
        put(32, phoff, 8);
        put(52, 64, 2);
        put(54, 56, 2);
        put(56, ph.size(), 2);
        for (std::size_t i = 0; i < ph.size(); ++i) {
            const std::size_t at = static_cast<std::size_t>(phoff) + i * 56;
            put(at, ph[i].type, 4);
            put(at + 8, ph[i].offset, 8);
            put(at + 16, ph[i].vaddr, 8);
            put(at + 24, ph[i].vaddr, 8);
            put(at + 32, ph[i].filesz, 8);
            put(at + 40, ph[i].memsz, 8);
        }
        return out;
    }
};

// A dynamic program as a linker lays it out: PT_PHDR, PT_INTERP, one PT_LOAD over the whole file,
// PT_DYNAMIC; the strings and the dynamic section in that segment. `tags` name strings by index.
struct DynProgram {
    ElfParts e;
    std::uint64_t dynOff = 0, dynSize = 0, strOff = 0;
    std::vector<std::uint64_t> at; // offset of each string in the table

    DynProgram(const std::vector<std::string> &strings, const std::vector<std::pair<std::uint64_t, std::size_t>> &tags, std::size_t extraSlots = 0,
               const std::string &interp = "/lib64/ld-linux-x86-64.so.2")
        : e(4 + extraSlots)
    {
        const std::uint64_t interpOff = e.append(interp + '\0', 1);
        std::string table(1, '\0');
        for (const std::string &str : strings) {
            at.push_back(table.size());
            table += str + '\0';
        }
        strOff = e.append(table, 1);
        std::vector<std::pair<std::uint64_t, std::uint64_t>> entries;
        for (const auto &[tag, index] : tags) {
            entries.emplace_back(tag, at[index]);
        }
        entries.emplace_back(5, ElfParts::base + strOff);
        entries.emplace_back(10, table.size());
        entries.emplace_back(0, 0);
        const std::string d = ElfParts::dyn(entries);
        dynOff = e.append(d);
        dynSize = d.size();
        e.ph = {{6, 64, ElfParts::base + 64, (4 + extraSlots) * 56, (4 + extraSlots) * 56},
                {3, interpOff, ElfParts::base + interpOff, interp.size() + 1, interp.size() + 1},
                {1, 0, ElfParts::base, e.data.size(), e.data.size()},
                {2, dynOff, ElfParts::base + dynOff, dynSize, dynSize}};
    }
    ElfParts::Ph &load()
    {
        return e.ph[2];
    }
    ElfParts::Ph &dynamic()
    {
        return e.ph[3];
    }
    void grow() // the PT_LOAD over everything appended since
    {
        load().filesz = load().memsz = e.data.size();
    }
};

std::optional<slbsafety::ElfLoadPaths> elfOf(const std::string &image)
{
    const int fd = ::memfd_create("elf", MFD_CLOEXEC);
    (void)!::write(fd, image.data(), image.size());
    auto r = slbsafety::readElfLoadPaths(fd);
    ::close(fd);
    return r;
}

// One test's file system: a real temporary directory mirrored into a FakeFs.
struct World {
    QTemporaryDir tmp;
    FakeFs fs;
    std::string dir;

    World()
    {
        init();
    }
    /// With the temporary directory at `templatePath` (…XXXXXX): for paths that must stay short
    /// wherever the build tree is (a "#!" line holds 255 bytes).
    explicit World(const QString &templatePath)
        : tmp(templatePath)
    {
        init();
    }

    void init()
    {
        dir = tmp.path().toStdString();
        fs.addParents(dir + "/x");
        fs.setRealRoot(dir); // the files below are real; /bin/sh and the like read as empty files
        fs.addDir("/bin", 0, 0, 0755);
        fs.addFile("/bin/sh", 0, 0, 0755);
        fs.addDir("/usr", 0, 0, 0755);
        fs.addDir("/usr/bin", 0, 0, 0755);
        fs.addFile("/usr/bin/python3", 0, 0, 0755);
        fs.addFile("/usr/bin/env", 0, 0, 0755);
        fs.addParents("/run/systemd/system/x");
        fs.addParents("/run/user/0/x");
        fs.setMode("/run/user/0", 0700);
    }

    std::string file(const std::string &name, const std::string &content, unsigned uid = 0, unsigned mode = 0755)
    {
        const std::string path = dir + "/" + name;
        const int fd = ::open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0700);
        if (fd >= 0) {
            (void)!::write(fd, content.data(), content.size());
            ::close(fd);
        }
        fs.addFile(path, uid, uid, mode);
        return path;
    }

    std::vector<std::string> pin(const std::string &path)
    {
        const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        struct stat st{};
        ::fstat(fd, &st);
        const std::string sha = slbsafety::sha256File(fd);
        ::close(fd);
        auto ns = [](const struct timespec &t) {
            return std::to_string(static_cast<long long>(t.tv_sec) * 1000000000LL + t.tv_nsec);
        };
        return {sha, std::to_string(st.st_dev), std::to_string(st.st_ino), std::to_string(st.st_size), ns(st.st_mtim), ns(st.st_ctim)};
    }
};

// Session::run() in a thread, the test on the other end of a socketpair.
struct Harness {
    FakeRunner runner;
    int sv[2] = {-1, -1};
    std::unique_ptr<Session> session;
    std::thread thread;
    std::atomic<bool> done{false};
    int rc = -1;
    slbproto::LineBuffer buf;

    void start(const CommandLine &cmd, const FakeFs &fs, Invoker who = tester())
    {
        ::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv);
        session = std::make_unique<Session>(cmd, who, sv[0], runner, fs.ops());
        thread = std::thread([this] {
            rc = session->run();
            done = true;
        });
    }
    void send(const std::string &l)
    {
        const std::string data = l + "\n";
        (void)!::write(sv[1], data.data(), data.size());
    }
    void closeWrite()
    {
        ::shutdown(sv[1], SHUT_WR);
    }
    std::optional<Message> next(int timeoutMs = 5000)
    {
        QElapsedTimer t;
        t.start();
        while (true) {
            if (const auto l = buf.next()) {
                return slbproto::parseLine(*l);
            }
            const int left = timeoutMs - static_cast<int>(t.elapsed());
            if (left <= 0) {
                return std::nullopt;
            }
            struct pollfd p{sv[1], POLLIN, 0};
            if (::poll(&p, 1, left) <= 0) {
                return std::nullopt;
            }
            char data[65536];
            const ssize_t n = ::read(sv[1], data, sizeof data);
            if (n <= 0) {
                return std::nullopt;
            }
            buf.feed(std::string_view(data, static_cast<std::size_t>(n)));
        }
    }
    // Reads messages until `verb` (with the given first field, if any) arrives; returns everything read.
    std::vector<Message> until(const std::string &verb, const std::string &first = {}, int timeoutMs = 5000)
    {
        std::vector<Message> seen;
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < timeoutMs) {
            const auto m = next(timeoutMs - static_cast<int>(t.elapsed()));
            if (!m) {
                break;
            }
            seen.push_back(*m);
            if (m->verb == verb && (first.empty() || (!m->fields.empty() && m->fields[0] == first))) {
                return seen;
            }
        }
        QStringList all;
        for (const Message &m : seen) {
            all << describe(m);
        }
        qWarning() << "did not see" << verb.c_str() << first.c_str() << "in" << all;
        return {};
    }
    bool waitDone(int timeoutMs = 10000)
    {
        QElapsedTimer t;
        t.start();
        while (!done && t.elapsed() < timeoutMs) {
            QTest::qWait(10);
        }
        if (done && thread.joinable()) {
            thread.join();
        }
        return done;
    }
    ~Harness()
    {
        if (sv[1] >= 0) {
            ::close(sv[1]); // EOF: the session ends once its items are gone
        }
        if (thread.joinable()) {
            thread.join();
        }
        if (sv[0] >= 0) {
            ::close(sv[0]);
        }
    }

    void spec(std::size_t i, const std::string &suffix, const std::string &cwd, int argIdx = 0, const std::vector<std::string> &env = {})
    {
        const std::string n = std::to_string(i);
        send(line("UNIT", {n, suffix, b64encode("Super Launchbox: Tool")}));
        send(line("CWD", {n, b64encode(cwd)}));
        send(line("ITEMARG", {n, std::to_string(argIdx)}));
        for (const std::string &e : env) {
            send(line("ENV", {n, b64encode(e)}));
        }
        send(line("OPT", {n, "allowDangerousEnv", "0"}));
    }
};

QStringList checks(const std::vector<Message> &msgs)
{
    QStringList out;
    for (const Message &m : msgs) {
        if (m.verb == "CHECK") {
            out << QString::fromStdString(m.fields[1] + " " + m.fields[2]);
        }
    }
    return out;
}

const Message *find(const std::vector<Message> &msgs, const std::string &verb)
{
    for (const Message &m : msgs) {
        if (m.verb == verb) {
            return &m;
        }
    }
    return nullptr;
}

std::string outText(const std::vector<Message> &msgs, const std::string &stream)
{
    std::string out;
    for (const Message &m : msgs) {
        if (m.verb == "OUT" && m.fields[1] == stream) {
            out += b64decode(m.fields[2]).value_or("?");
        }
    }
    return out;
}

// A session without a channel for field checks: returns the outgoing lines.
std::vector<std::string> feed(const std::vector<std::string> &lines, const std::vector<ItemArgs> &items = {direct("/bin/sh")})
{
    World w;
    FakeRunner runner;
    runner.forkChildren = false;
    Session s(cmdFor(items), tester(), -1, runner, w.fs.ops());
    for (const std::string &l : lines) {
        s.handleLine(l);
    }
    return s.takeOutgoing();
}

bool protocolError(const std::vector<std::string> &out)
{
    for (const std::string &l : out) {
        if (l.rfind("ERROR proto ", 0) == 0) {
            return true;
        }
    }
    return false;
}
}

// One test's passwordless set-up: the status directory in a temporary directory (owned by
// the test user, who stands in for root here), the passwordless copy switched on, runs and
// approval sessions through the Harness.
struct Passwordless {
    World &w;
    QTemporaryDir tmp;
    std::string dir;

    explicit Passwordless(World &world)
        : w(world)
    {
        dir = tmp.path().toStdString() + "/state";
        ::mkdir(dir.c_str(), 0755);
        slbhelper::setSudoStateDir(dir, unsigned(::getuid()), false);
        slbhelper::setPasswordless(true);
    }
    ~Passwordless()
    {
        slbhelper::setPasswordless(false);
        slbhelper::setSudoStateDir(slbsudoers::kStateDir, 0, true);
    }
    std::string stateDir() const
    {
        return dir;
    }
    void mode(const std::string &text, unsigned perm = 0644)
    {
        const std::string path = dir + "/" + slbsudoers::modeFileName(U);
        ::unlink(path.c_str());
        const int fd = ::open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
        (void)!::write(fd, text.data(), text.size());
        ::fchmod(fd, perm);
        ::close(fd);
    }
    std::size_t startedTotal = 0;
    std::size_t started() const
    {
        return startedTotal;
    }
    void sendSpec(Harness &h, const ItemArgs &args, const std::vector<std::string> &env, const std::string &cwd, const std::vector<std::string> &limit)
    {
        h.spec(0, kSuffix0, cwd.empty() ? w.dir : cwd, args.itemArgIndex, env);
        if (!limit.empty()) {
            h.send(line("LIMIT", {"0", limit[0], limit[1]}));
        }
    }
    std::vector<Message> run(const ItemArgs &args, const std::vector<std::string> &env, const std::string &cwd = {},
                             const std::vector<std::string> &limit = {})
    {
        Harness h;
        h.start(cmdFor({args}), w.fs);
        if (!h.next()) {
            return {};
        }
        sendSpec(h, args, env, cwd, limit);
        if (args.gui) {
            h.send(line("DISPLAY", {"0", b64encode(""), b64encode(""), b64encode("")}));
        }
        h.send(line("RUN", {"0"}));
        auto msgs = h.until("EXIT", "0");
        h.send(line("BYE", {}));
        h.waitDone();
        startedTotal += h.runner.requests.size();
        lastRequests = h.runner.requests;
        return msgs;
    }
    std::vector<slbhelper::LaunchRequest> lastRequests;
    std::vector<Message> approve(const ItemArgs &args, const std::vector<std::string> &env, const std::string &key = "/k",
                                 const std::string &cwd = {}, const std::string &name = "Tool (as the dialog showed it)")
    {
        // an approval needs a password: never the passwordless copy
        slbhelper::setPasswordless(false);
        CommandLine c = cmdFor({args});
        c.mode = CommandLine::Mode::Approve;
        c.approveKey = key;
        c.approveName = name;
        c.approveCwd = cwd.empty() ? w.dir : cwd; // what the password dialog showed
        c.approveEnv = env;
        Harness h;
        h.start(c, w.fs);
        std::vector<Message> msgs;
        if (h.next()) {
            sendSpec(h, args, env, cwd, {});
            h.send(line("RUN", {"0"}));
            msgs = h.until("EXIT", "0");
            h.send(line("BYE", {}));
            h.waitDone();
            startedTotal += h.runner.requests.size();
        }
        slbhelper::setPasswordless(true);
        return msgs;
    }
};

class TestHelperSession : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void helloAndFullRun()
    {
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\necho hi\n");
        Harness h;
        h.runner.fallback.out = "hello\n";
        h.runner.fallback.err = "oops\n";
        h.runner.fallback.exitCode = 3;
        h.start(cmdFor({direct(item)}), w.fs);
        auto hello = h.next();
        QVERIFY(hello);
        QCOMPARE(describe(*hello), QStringLiteral("HELLO 1 %1 1 tester").arg(QString::fromStdString(hello->fields[1])));
        QVERIFY(!hello->fields[1].empty());

        h.spec(0, kSuffix0, w.dir, 0, {"FOO=bar", "LD_PRELOAD=/tmp/x.so", "LANG=de_DE.UTF-8"});
        h.send(line("LIMIT", {"0", "nice", "-5"}));
        h.send(line("LIMIT", {"0", "ioclass", "2"}));
        h.send(line("LIMIT", {"0", "ioprio", "7"}));
        h.send(line("LIMIT", {"0", "cpuquota", "50"}));
        h.send(line("LIMIT", {"0", "memorymax", "2097152"}));
        h.send(line("LIMIT", {"0", "memoryhigh", "1048576"}));
        h.send(line("LIMIT", {"0", "cpuweight", "200"}));
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0");
        QVERIFY(!msgs.empty());
        // S14 (no pin) and S12 (LD_PRELOAD dropped)
        QCOMPARE(checks(msgs), (QStringList{"warn S14", "warn S12"}));
        for (const Message &m : msgs) {
            if (m.verb == "CHECK" && m.fields[2] == "S12") {
                QCOMPARE(b64decode(m.fields[3]).value(), std::string("dropped\nLD_PRELOAD"));
            }
        }
        const Message *started = find(msgs, "STARTED");
        QVERIFY(started);
        QCOMPARE(started->fields[1], kUnit0 + ".scope");
        QVERIFY(std::stoi(started->fields[2]) > 0);
        QCOMPARE(outText(msgs, "1"), std::string("hello\n"));
        QCOMPARE(outText(msgs, "2"), std::string("oops\n"));
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 exited 3"));

        h.send(line("BYE", {}));
        QVERIFY(h.waitDone());
        QCOMPARE(h.rc, 0);

        // the LaunchRequest
        QCOMPARE(h.runner.requests.size(), std::size_t(1));
        const LaunchRequest &r = h.runner.requests[0];
        QCOMPARE(r.unitName, kUnit0);
        QCOMPARE(r.slice, std::string("superlaunchbox.slice"));
        QCOMPARE(r.description, std::string("Super Launchbox: Tool"));
        QCOMPARE(r.argv, std::vector<std::string>{item});
        QCOMPARE(r.cwd, w.dir);
        QCOMPARE(r.nice.value_or(99), -5);
        QCOMPARE(r.ioClass.value_or(99), 2);
        QCOMPARE(r.ioPrio.value_or(99), 7);
        QCOMPARE(r.scopeProperties, (std::vector<std::string>{"MemoryMax=2097152", "MemoryHigh=1048576", "CPUQuota=50%", "CPUWeight=200"}));
        QVERIFY(!r.tty);
        auto has = [&r](const std::string &e) {
            return std::find(r.envp.begin(), r.envp.end(), e) != r.envp.end();
        };
        QVERIFY(has(std::string("PATH=") + slbsafety::kRootPath));
        QVERIFY(has("HOME=/root"));
        QVERIFY(has("FOO=bar"));
        QVERIFY(has("LANG=de_DE.UTF-8"));
        QVERIFY(has("SUPERLAUNCHBOX_INVOKING_UID=1000"));
        QVERIFY(has("SUPERLAUNCHBOX_RUN_ID=0f3c9a1b2c3d4e5f"));
        for (const std::string &e : r.envp) {
            QVERIFY2(e.rfind("LD_PRELOAD=", 0) != 0, e.c_str());
            QVERIFY2(e.rfind("XDG_RUNTIME_DIR=", 0) != 0, e.c_str()); // no gui flag
        }
    }

    void systemdRunNeverExpandsArguments()
    {
        // systemd-run 258 and newer expand "$NAME" in the arguments of a scope's command from
        // the environment (which the channel supplies) unless told not to; the item's words must
        // reach the program as they were authenticated, and the option must come before the "--"
        LaunchRequest req;
        req.unitName = kUnit0;
        req.description = "Super Launchbox: Tool";
        req.argv = {"/usr/bin/tool", "$HOME", "${FOO}", "$$", "a$b"};
        req.scopeProperties = {"CPUWeight=50"};
        const std::vector<std::string> argv = slbhelper::systemdRunArgv(req, "/usr/bin/systemd-run");
        QCOMPARE(argv,
                 (std::vector<std::string>{"/usr/bin/systemd-run", "--scope", "--quiet", "--collect", "--expand-environment=no", "--unit=" + kUnit0,
                                           "--slice=superlaunchbox.slice", "--description=Super Launchbox: Tool", "-p", "CPUWeight=50", "--",
                                           "/usr/bin/tool", "$HOME", "${FOO}", "$$", "a$b"}));
        // the retry without the slice keeps it
        req.slice.clear();
        const std::vector<std::string> again = slbhelper::systemdRunArgv(req, "/usr/bin/systemd-run");
        const auto dashes = std::find(again.begin(), again.end(), "--");
        QVERIFY(std::find(again.begin(), dashes, "--expand-environment=no") != dashes);
        QVERIFY(std::find(again.begin(), again.end(), "--slice=superlaunchbox.slice") == again.end());
    }

    void cleanItemSaysOk()
    {
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Harness h;
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        auto pin = w.pin(item);
        pin.insert(pin.begin(), "0");
        h.send(line("PIN", pin));
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0");
        QCOMPARE(checks(msgs), QStringList{"ok -"});
        const Message *ok = find(msgs, "CHECK");
        QCOMPARE(ok->fields.size(), std::size_t(4));
        QCOMPARE(ok->fields[3], std::string());
        h.send(line("BYE", {}));
        QVERIFY(h.waitDone());
    }

    void checkOrderAndRefusal()
    {
        // in this order: runner ok, S05 (user script), S17 (env program missing), S14, S34, S12 → refused
        World w;
        const std::string script = w.file("x.py", "#!/usr/bin/env nosuchpython\nprint(1)\n", U, 0644);
        ItemArgs a;
        a.argv = {"/usr/bin/python3", script};
        a.itemArgIndex = 1;
        Harness h;
        h.start(cmdFor({a}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir + "/missing-dir", 1, {"LD_AUDIT=x"});
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0");
        QCOMPARE(checks(msgs), (QStringList{"warn S05", "refuse S17", "warn S14", "refuse S34", "warn S12"}));
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 refused 0"));
        QCOMPARE(h.runner.requestCount(), std::size_t(0));
        for (const Message &m : msgs) {
            if (m.verb == "CHECK" && m.fields[2] == "S17") {
                QCOMPARE(b64decode(m.fields[3]).value(), std::string("nosuchpython"));
            }
            if (m.verb == "CHECK" && m.fields[2] == "S34") {
                QCOMPARE(b64decode(m.fields[3]).value(), w.dir + "/missing-dir");
            }
        }
        h.send(line("BYE", {}));
        QVERIFY(h.waitDone());
        QCOMPARE(h.rc, 0);
    }

    void foreignOwnerRefused()
    {
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n", 4000001, 0755);
        Harness h;
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0");
        QCOMPARE(checks(msgs), (QStringList{"refuse S01", "warn S14"}));
        const Message *c = find(msgs, "CHECK");
        QCOMPARE(b64decode(c->fields[3]).value(), item + "\nuser:#4000001");
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 refused 0"));
        h.send(line("BYE", {}));
        QVERIFY(h.waitDone());
    }

    void groupWithAnotherMemberIsNotPrivate()
    {
        // the user's primary group is trusted only as the user's private group, and a group
        // named like the user is that only while nobody else is in it. Any group of this system
        // with a member stands in for one an administrator added somebody to
        std::string name;
        unsigned gid = 0;
        ::setgrent();
        while (const struct group *gr = ::getgrent()) {
            if (name.empty() && gr->gr_gid != 0 && gr->gr_name && gr->gr_mem && gr->gr_mem[0] && std::string(gr->gr_mem[0]) != gr->gr_name) {
                name = gr->gr_name;
                gid = static_cast<unsigned>(gr->gr_gid);
            }
        }
        ::endgrent();
        if (name.empty()) {
            QSKIP("no group of this system has a member");
        }
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\necho hi\n", U, 0775);
        w.fs.setOwner(item, U, gid);
        Invoker who = tester();
        who.name = name; // the invoking user's name is the group's: only the member makes it shared
        who.gid = gid;
        Harness h;
        h.start(cmdFor({direct(item)}), w.fs, who);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0");
        QVERIFY(!msgs.empty());
        QCOMPARE(checks(msgs), (QStringList{"refuse S01", "warn S05", "warn S14"}));
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), item + "\ngroup:" + name);
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 refused 0"));
        QCOMPARE(h.runner.requests.size(), std::size_t(0));
    }

    void notExecutableRefused()
    {
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n", 0, 0644);
        Harness h;
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0");
        QVERIFY(checks(msgs).contains(QStringLiteral("refuse S01")));
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 refused 0"));
    }

    void pinMismatch()
    {
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Harness h;
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        auto pin = w.pin(item);
        pin[0] = std::string(64, 'a');
        pin.insert(pin.begin(), "0");
        h.send(line("PIN", pin));
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0");
        QCOMPARE(checks(msgs), QStringList{"refuse S06"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), item + "\nhash");
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 refused 0"));
    }

    void interpreterOfShebangChecked()
    {
        World w;
        w.fs.addDir("/opt", 0, 0, 0755);
        w.fs.addFile("/opt/interp", 4000002, 4000002, 0755);
        const std::string item = w.file("tool", "#!/opt/interp -x\n");
        Harness h;
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0");
        QCOMPARE(checks(msgs), (QStringList{"refuse S04", "warn S14"}));
    }

    void earlySystemdRunFailure()
    {
        // systemd-run exits before the scope appeared
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Harness h;
        h.runner.fallback.scopeAppears = false;
        h.runner.fallback.exitCode = 1;
        h.runner.fallback.err = "Failed to start transient scope unit: Unit already exists.\n";
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0");
        QVERIFY(!find(msgs, "STARTED"));
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 failed 1001"));
        QVERIFY(outText(msgs, "2").find("Unit already exists") != std::string::npos);
        QCOMPARE(h.runner.requestCount(), std::size_t(1)); // no slice retry for this error
    }

    void sliceFallback()
    {
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Harness h;
        FakeRunner::Script bad;
        bad.scopeAppears = false;
        bad.exitCode = 1;
        bad.err = "Failed to start transient scope unit: Slice superlaunchbox.slice cannot be created.\n";
        h.runner.scripts.push_back(bad);
        h.runner.fallback.exitCode = 0;
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0");
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 exited 0"));
        QVERIFY(find(msgs, "STARTED"));
        h.send(line("BYE", {}));
        QVERIFY(h.waitDone());
        QCOMPARE(h.runner.requests.size(), std::size_t(2));
        QCOMPARE(h.runner.requests[0].slice, std::string("superlaunchbox.slice"));
        QCOMPARE(h.runner.requests[1].slice, std::string());
    }

    void quickExitAfterScopeCollected()
    {
        // the item exited at once and systemd already collected its scope, so the zombie's
        // cgroup path ends in " (deleted)". That is the scope: the item's own exit status, and
        // its stderr naming a slice must never start it a second time.
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Harness h;
        h.runner.fallback.scopeDeleted = true;
        h.runner.fallback.exitCode = 1;
        h.runner.fallback.err = "Failed to start transient scope unit: Slice superlaunchbox.slice cannot be created.\n";
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0");
        QVERIFY(find(msgs, "STARTED"));
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 exited 1"));
        h.send(line("BYE", {}));
        QVERIFY(h.waitDone());
        QCOMPARE(h.runner.requestCount(), std::size_t(1));
    }

    void exitBetweenScopeCheckAndReaping()
    {
        // the item moves into its scope, runs and exits right after a scope check that did not see
        // it there. Its zombie's cgroup is looked at before it is reaped, so it is the item's own
        // exit, never "failed 1000+N" or a second start.
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Harness h;
        h.runner.fallback.exitDuringScopeCheck = true;
        h.runner.fallback.exitCode = 1;
        h.runner.fallback.err = "Failed to start transient scope unit: Slice superlaunchbox.slice cannot be created.\n";
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0");
        QVERIFY(find(msgs, "STARTED"));
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 exited 1"));
        h.send(line("BYE", {}));
        QVERIFY(h.waitDone());
        QCOMPARE(h.runner.requestCount(), std::size_t(1));
    }

    void noSliceRetryWithoutSystemdRunError_data()
    {
        QTest::addColumn<QByteArray>("err");
        QTest::addColumn<int>("exitCode");
        QTest::addColumn<QString>("expected");
        // the item's own words (systemctl run as root, say) are not systemd-run's refusal
        QTest::newRow("item output") << QByteArray("Unit backup.slice could not be found.\n") << 1 << QStringLiteral("EXIT 0 failed 1001");
        QTest::newRow("prefix not at line start") << QByteArray("echo: Failed to start transient scope unit: slice\n") << 1
                                                  << QStringLiteral("EXIT 0 failed 1001");
        // systemd-run's message, but not its exit status
        QTest::newRow("other exit status") << QByteArray("Failed to start transient scope unit: Slice superlaunchbox.slice cannot be created.\n") << 3
                                           << QStringLiteral("EXIT 0 failed 1003");
    }
    void noSliceRetryWithoutSystemdRunError()
    {
        QFETCH(QByteArray, err);
        QFETCH(int, exitCode);
        QFETCH(QString, expected);
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Harness h;
        h.runner.fallback.scopeAppears = false;
        h.runner.fallback.exitCode = exitCode;
        h.runner.fallback.err = err.toStdString();
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0");
        QCOMPARE(describe(msgs.back()), expected);
        QCOMPARE(h.runner.requestCount(), std::size_t(1));
    }

    void spawnFailure()
    {
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Harness h;
        h.runner.fallback.failSpawn = true;
        h.runner.fallback.spawnErrno = ENOENT;
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0");
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 failed %1").arg(ENOENT));
    }

    void exitWaitsForEmptyCgroup()
    {
        // the main process is gone but the scope stays populated for a while
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Harness h;
        h.runner.fallback.populatedAfterExitMs = 700;
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        QElapsedTimer t;
        t.start();
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0", 8000);
        QVERIFY(!msgs.empty());
        QVERIFY2(t.elapsed() >= 600, qPrintable(QString::number(t.elapsed())));
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 exited 0"));
    }

    void killedAndDumped()
    {
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Harness h;
        FakeRunner::Script killed;
        killed.signal = SIGUSR1;
        h.runner.scripts.push_back(killed);
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0");
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 killed %1").arg(SIGUSR1));
    }

    void stopRunningItem()
    {
        // STOP → signalScope(<unit>.scope, signal); the later EXIT is the result
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Harness h;
        h.runner.fallback.lifeMs = 20000;
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        QVERIFY(!h.until("STARTED", "0").empty());
        h.send(line("STOP", {"0", "TERM"}));
        const auto msgs = h.until("EXIT", "0");
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 killed 15"));
        std::lock_guard<std::mutex> lock(h.runner.mutex);
        QCOMPARE(h.runner.signalLog.size(), std::size_t(1));
        QCOMPARE(h.runner.signalLog[0].first, kUnit0 + ".scope");
        QCOMPARE(h.runner.signalLog[0].second, SIGTERM);
    }

    void stopNumberAndKill()
    {
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Harness h;
        h.runner.fallback.lifeMs = 20000;
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        QVERIFY(!h.until("STARTED", "0").empty());
        h.send(line("STOP", {"0", "10"}));
        QCOMPARE(describe(h.until("EXIT", "0").back()), QStringLiteral("EXIT 0 killed 10"));
        h.send(line("STOP", {"0", "KILL"})); // after EXIT: ignored
        h.send(line("BYE", {}));
        QVERIFY(h.waitDone());
        std::lock_guard<std::mutex> lock(h.runner.mutex);
        QCOMPARE(h.runner.signalLog.size(), std::size_t(1));
    }

    void stopBeforeRun()
    {
        // STOP removes the item; a RUN for it then is a protocol error
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Harness h;
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("STOP", {"0", "TERM"}));
        QCOMPARE(describe(h.until("EXIT", "0").back()), QStringLiteral("EXIT 0 failed 125"));
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("ERROR");
        QCOMPARE(msgs.back().fields[0], std::string("proto"));
        QVERIFY(h.waitDone());
        QCOMPARE(h.rc, 5); // protocol error with nothing running
        QCOMPARE(h.runner.requestCount(), std::size_t(0));
    }

    void byeDropsUnrunItems()
    {
        World w;
        const std::string a = w.file("a", "#!/bin/sh\n");
        const std::string b = w.file("b", "#!/bin/sh\n");
        Harness h;
        h.runner.fallback.lifeMs = 300;
        h.start(cmdFor({direct(a), direct(b)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.spec(1, kSuffix1, w.dir);
        h.send(line("RUN", {"0"}));
        h.send(line("BYE", {}));
        const auto first = h.until("EXIT", "1");
        QCOMPARE(describe(first.back()), QStringLiteral("EXIT 1 failed 125"));
        QCOMPARE(describe(h.until("EXIT", "0").back()), QStringLiteral("EXIT 0 exited 0"));
        QVERIFY(h.waitDone());
        QCOMPARE(h.rc, 0);
        // RUN after BYE is not read any more
        QCOMPARE(h.runner.requestCount(), std::size_t(1));
    }

    void sequentialRuns()
    {
        // RUN 1 after EXIT 0 (sequential batch, Manual policy)
        World w;
        const std::string a = w.file("a", "#!/bin/sh\n");
        const std::string b = w.file("b", "#!/bin/sh\n");
        Harness h;
        h.start(cmdFor({direct(a), direct(b)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.spec(1, kSuffix1, w.dir);
        h.send(line("RUN", {"0"}));
        QCOMPARE(describe(h.until("EXIT", "0").back()), QStringLiteral("EXIT 0 exited 0"));
        h.send(line("RUN", {"1"}));
        const auto msgs = h.until("EXIT", "1");
        QCOMPARE(find(msgs, "STARTED")->fields[1], "superlaunchbox-tester-" + kSuffix1 + ".scope");
        h.send(line("BYE", {}));
        QVERIFY(h.waitDone());
        QCOMPARE(h.runner.requestCount(), std::size_t(2));
    }

    void eofKeepsItemsRunning()
    {
        // the widget goes away; the item runs to its end, then the helper exits
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Harness h;
        h.runner.fallback.lifeMs = 600;
        h.runner.fallback.out = "after eof\n";
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        QVERIFY(!h.until("STARTED", "0").empty());
        QElapsedTimer t;
        t.start();
        h.closeWrite();
        QVERIFY(h.waitDone());
        QVERIFY2(t.elapsed() >= 400, qPrintable(QString::number(t.elapsed())));
        QCOMPARE(h.rc, 0);
        std::lock_guard<std::mutex> lock(h.runner.mutex);
        QVERIFY(h.runner.signalLog.empty()); // nothing was stopped
    }

    void protocolErrorKeepsRunningItems()
    {
        // ERROR, no further RUN, but a running item is supervised to its end
        World w;
        const std::string a = w.file("a", "#!/bin/sh\n");
        const std::string b = w.file("b", "#!/bin/sh\n");
        Harness h;
        h.runner.fallback.lifeMs = 400;
        h.start(cmdFor({direct(a), direct(b)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.spec(1, kSuffix1, w.dir);
        h.send(line("RUN", {"0"}));
        QVERIFY(!h.until("STARTED", "0").empty());
        h.send("WHAT 0");
        auto msgs = h.until("ERROR");
        QCOMPARE(msgs.back().fields[0], std::string("proto"));
        QCOMPARE(describe(h.until("EXIT", "1").back()), QStringLiteral("EXIT 1 failed 125"));
        QCOMPARE(describe(h.until("EXIT", "0").back()), QStringLiteral("EXIT 0 exited 0"));
        h.send(line("RUN", {"1"})); // ignored after the error
        QVERIFY(h.waitDone());
        QCOMPARE(h.rc, 0);
        QCOMPARE(h.runner.requestCount(), std::size_t(1));
    }

    void overlongLine()
    {
        World w;
        Harness h;
        h.start(cmdFor({direct("/bin/sh")}), w.fs);
        QVERIFY(h.next());
        const std::string big(slbproto::kMaxLine + 10, 'A');
        (void)!::write(h.sv[1], big.data(), big.size());
        const auto msgs = h.until("ERROR");
        QVERIFY(!msgs.empty());
        QCOMPARE(b64decode(msgs.back().fields[1]).value(), std::string("line longer than 1 MiB"));
        QVERIFY(h.waitDone());
        QCOMPARE(h.rc, 5);
    }

    void idleTimeout()
    {
        // the idle limit, shortened
        setIdleTimeoutMs(300);
        World w;
        Harness h;
        h.start(cmdFor({direct("/bin/sh")}), w.fs);
        QVERIFY(h.next());
        const auto msgs = h.until("ERROR", "timeout", 3000);
        setIdleTimeoutMs(300000);
        QVERIFY(!msgs.empty());
        QCOMPARE(describe(h.until("EXIT", "0").back()), QStringLiteral("EXIT 0 failed 125"));
        QVERIFY(h.waitDone());
    }

    void outputBound()
    {
        // the queue is bounded; dropped output is counted and reported before EXIT
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Harness h;
        h.runner.fallback.out = std::string(12 * 1024 * 1024, 'x');
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        QTest::qWait(1500); // let the helper read everything while nobody reads the channel
        const auto msgs = h.until("EXIT", "0", 20000);
        QVERIFY(!msgs.empty());
        const std::string out = outText(msgs, "1");
        QVERIFY2(out.size() < 12u * 1024 * 1024, qPrintable(QString::number(out.size())));
        QVERIFY(out.size() > 4u * 1024 * 1024);
        const std::string err = outText(msgs, "2");
        QVERIFY2(err.find("bytes of output dropped]") != std::string::npos, err.c_str());
        QCOMPARE(out.size() + std::stoull(err.substr(err.find(": ") + 2)), std::size_t(12 * 1024 * 1024));
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 exited 0"));
    }

    void withoutSystemd()
    {
        // no /run/systemd/system → S32, no scope, STARTED i - pid
        World w;
        w.fs.remove("/run/systemd/system");
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Harness h;
        h.runner.fallback.lifeMs = 100;
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0");
        QVERIFY(checks(msgs).contains(QStringLiteral("warn S32")));
        QCOMPARE(find(msgs, "STARTED")->fields[1], std::string("-"));
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 exited 0"));
        h.send(line("BYE", {}));
        QVERIFY(h.waitDone());
        QCOMPARE(h.runner.requests[0].unitName, std::string());
    }

    void displayPassThrough()
    {
        World w;
        w.fs.addDir("/run/user/1000", U, NoPrivateGid, 0700);
        w.fs.addFile("/run/user/1000/wayland-0", U, NoPrivateGid, 0755); // not a socket → dropped, S31
        w.fs.addFile("/run/user/1000/xauth", U, NoPrivateGid, 0600);
        const std::string item = w.file("tool", "#!/bin/sh\n");
        ItemArgs a = direct(item);
        a.gui = true;
        Harness h;
        h.start(cmdFor({a}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("DISPLAY", {"0", b64encode("/run/user/1000/wayland-0"), b64encode(":0"), b64encode("/run/user/1000/xauth")}));
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("EXIT", "0");
        QVERIFY(checks(msgs).contains(QStringLiteral("warn S31")));
        h.send(line("BYE", {}));
        QVERIFY(h.waitDone());
        const auto &env = h.runner.requests[0].envp;
        auto has = [&env](const std::string &e) {
            return std::find(env.begin(), env.end(), e) != env.end();
        };
        QVERIFY(has("DISPLAY=:0"));
        QVERIFY(has("XAUTHORITY=/run/user/1000/xauth"));
        QVERIFY(has("XDG_RUNTIME_DIR=/run/user/0"));
        for (const std::string &e : env) {
            QVERIFY2(e.rfind("WAYLAND_DISPLAY=", 0) != 0, e.c_str());
        }
    }

    void ttyExitCodes()
    {
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        for (const auto &[script, expected] : {std::pair{FakeRunner::Script{7, 0, 0, {}, {}, false, 0, true, 0}, 7},
                                               std::pair{FakeRunner::Script{0, SIGUSR2, 0, {}, {}, false, 0, true, 0}, 128 + SIGUSR2}}) {
            Harness h;
            h.runner.fallback = script;
            CommandLine c = cmdFor({direct(item)}, true);
            c.hold = Hold::Never;
            h.start(c, w.fs);
            QVERIFY(h.next());
            h.spec(0, kSuffix0, w.dir);
            h.send(line("RUN", {"0"}));
            const auto msgs = h.until("EXIT", "0");
            QVERIFY(!find(msgs, "OUT")); // the terminal shows the output
            h.send(line("BYE", {}));
            QVERIFY(h.waitDone());
            QCOMPARE(h.rc, expected);
            QVERIFY(h.runner.requests[0].tty);
        }
        // refused → 125
        const std::string foreign = w.file("foreign", "#!/bin/sh\n", 4000003, 0755);
        Harness h;
        CommandLine c = cmdFor({direct(foreign)}, true);
        h.start(c, w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        QCOMPARE(describe(h.until("EXIT", "0").back()), QStringLiteral("EXIT 0 refused 0"));
        h.send(line("BYE", {}));
        QVERIFY(h.waitDone());
        QCOMPARE(h.rc, 125);
    }

    void adoptRefused()
    {
        World w;
        const std::string src = w.file("tool", "#!/bin/sh\n", 4000004, 0755);
        CommandLine c;
        c.mode = CommandLine::Mode::Adopt;
        c.method = "pkexec";
        c.adoptSrc = src;
        c.adoptName = "tool-0123456789ab";
        Harness h;
        h.start(c, w.fs);
        const auto hello = h.next();
        QVERIFY(hello);
        QCOMPARE(hello->fields[2], std::string("0"));
        const auto msgs = h.until("CHECK");
        QCOMPARE(checks(msgs), QStringList{"refuse S01"});
        QVERIFY(h.waitDone());
        QCOMPARE(h.rc, 1);
        while (const auto m = h.next(200)) {
            QVERIFY(m->verb != "ADOPTED");
        }
    }

    // ---- Field validation without a channel ----

    void validSpecIsSilent()
    {
        const auto out = feed({line("UNIT", {"0", kSuffix0, b64encode("Super Launchbox: Café")}), line("CWD", {"0", b64encode("/")}),
                               line("ITEMARG", {"0", "0"}), line("ENV", {"0", b64encode("A=b c\nd")}), line("LIMIT", {"0", "nice", "19"}),
                               line("LIMIT", {"0", "nice", "-20"}), line("LIMIT", {"0", "memorymax", "1048576"}),
                               line("LIMIT", {"0", "memoryhigh", "4611686018427387904"}), line("LIMIT", {"0", "cpuquota", "100000"}),
                               line("LIMIT", {"0", "cpuweight", "10000"}), line("LIMIT", {"0", "ioclass", "3"}), line("LIMIT", {"0", "ioprio", "0"}),
                               line("PIN", {"0", std::string(64, 'f'), "1", "2", "3", "4", "5"}), line("OPT", {"0", "allowDangerousEnv", "0"})});
        QVERIFY2(out.empty(), out.empty() ? "" : out.front().c_str());
    }

    void fieldRules_data()
    {
        QTest::addColumn<QStringList>("lines");
        auto row = [](const char *name, const std::vector<std::string> &lines) {
            QStringList l;
            for (const std::string &s : lines) {
                l << QString::fromStdString(s);
            }
            QTest::newRow(name) << l;
        };
        const std::string unit = line("UNIT", {"0", kSuffix0, b64encode("d")});
        const std::string cwd = line("CWD", {"0", b64encode("/")});
        row("unparsable", {"run 0"});
        row("unknown verb", {"FLY 0"});
        row("no index", {"RUN"});
        row("index out of range", {line("RUN", {"1"})});
        row("index not a number", {line("RUN", {"x"})});
        row("bye with fields", {line("BYE", {"0"})});
        row("suffix upper", {line("UNIT", {"0", "K3M9X2QA_6b1f0e2a9c44-0f3c9a1b2c3d4e5f", b64encode("d")})});
        row("suffix short", {line("UNIT", {"0", "k3m9x2qa_6b1f0e2a9c4-0f3c9a1b2c3d4e5f", b64encode("d")})});
        row("suffix no underscore", {line("UNIT", {"0", "k3m9x2qa-6b1f0e2a9c44-0f3c9a1b2c3d4e5f", b64encode("d")})});
        row("description control", {line("UNIT", {"0", kSuffix0, b64encode("a\nb")})});
        row("description C1", {line("UNIT", {"0", kSuffix0, b64encode("a\xc2\x85")})});
        row("description bad utf8", {line("UNIT", {"0", kSuffix0, b64encode("a\xff")})});
        row("description overlong utf8", {line("UNIT", {"0", kSuffix0, b64encode("\xc0\xaf")})});
        row("description too long", {line("UNIT", {"0", kSuffix0, b64encode(std::string(257, 'a'))})});
        row("description bad b64", {line("UNIT", {"0", kSuffix0, "Zg="})});
        row("cwd relative", {line("CWD", {"0", b64encode("tmp")})});
        row("cwd nul", {line("CWD", {"0", b64encode(std::string("/tmp\0x", 6))})});
        row("cwd too long", {line("CWD", {"0", b64encode("/" + std::string(4096, 'a'))})});
        row("itemarg mismatch", {line("ITEMARG", {"0", "1"})});
        row("env no equals", {line("ENV", {"0", b64encode("NAME")})});
        row("env bad name", {line("ENV", {"0", b64encode("1A=x")})});
        row("display without gui", {line("DISPLAY", {"0", "", b64encode(":0"), ""})});
        row("nice range", {line("LIMIT", {"0", "nice", "-21"})});
        row("nice plus", {line("LIMIT", {"0", "nice", "+1"})});
        row("ioclass range", {line("LIMIT", {"0", "ioclass", "4"})});
        row("ioprio range", {line("LIMIT", {"0", "ioprio", "8"})});
        row("cpuquota zero", {line("LIMIT", {"0", "cpuquota", "0"})});
        row("cpuquota range", {line("LIMIT", {"0", "cpuquota", "100001"})});
        row("memorymax small", {line("LIMIT", {"0", "memorymax", "1048575"})});
        row("memoryhigh huge", {line("LIMIT", {"0", "memoryhigh", "4611686018427387905"})});
        row("cpuweight range", {line("LIMIT", {"0", "cpuweight", "10001"})});
        row("unknown limit", {line("LIMIT", {"0", "tasksmax", "10"})});
        row("pin upper hex", {line("PIN", {"0", std::string(64, 'F'), "1", "2", "3", "4", "5"})});
        row("pin short", {line("PIN", {"0", std::string(63, 'f'), "1", "2", "3", "4", "5"})});
        row("pin fields", {line("PIN", {"0", std::string(64, 'f'), "1", "2", "3", "4"})});
        row("pin negative dev", {line("PIN", {"0", std::string(64, 'f'), "-1", "2", "3", "4", "5"})});
        row("opt without flag", {line("OPT", {"0", "allowDangerousEnv", "1"})});
        row("opt unknown key", {line("OPT", {"0", "allowRoot", "1"})});
        row("opt bad value", {line("OPT", {"0", "allowDangerousEnv", "yes"})});
        row("stop bad", {line("STOP", {"0", "HUP"})});
        row("stop zero", {line("STOP", {"0", "0"})});
        row("stop 65", {line("STOP", {"0", "65"})});
        row("run without unit", {cwd, line("RUN", {"0"})});
        row("run without cwd", {unit, line("RUN", {"0"})});
    }
    void fieldRules()
    {
        QFETCH(QStringList, lines);
        std::vector<std::string> l;
        for (const QString &s : lines) {
            l.push_back(s.toStdString());
        }
        const auto out = feed(l);
        QVERIFY(protocolError(out));
    }

    void envLimits()
    {
        std::vector<std::string> lines;
        for (int i = 0; i < 512; ++i) {
            lines.push_back(line("ENV", {"0", b64encode("V" + std::to_string(i) + "=x")}));
        }
        QVERIFY(!protocolError(feed(lines)));
        lines.push_back(line("ENV", {"0", b64encode("ONE_TOO_MANY=x")}));
        QVERIFY(protocolError(feed(lines)));
        // 256 KiB per item
        const std::string big = "BIG=" + std::string(200 * 1024, 'x');
        QVERIFY(!protocolError(feed({line("ENV", {"0", b64encode(big)})})));
        QVERIFY(protocolError(feed({line("ENV", {"0", b64encode(big)}), line("ENV", {"0", b64encode(big)})})));
    }

    void displayRules()
    {
        ItemArgs gui = direct("/bin/sh");
        gui.gui = true;
        auto display = [&gui](const std::string &wl, const std::string &x11, const std::string &xa) {
            return protocolError(feed({line("DISPLAY", {"0", b64encode(wl), b64encode(x11), b64encode(xa)})}, {gui}));
        };
        QVERIFY(!display("/run/user/1000/wayland-0", ":0", "/run/user/1000/xauth_x"));
        QVERIFY(!display("", "", ""));
        QVERIFY(!display("", "host.example-1:10.2", ""));
        QVERIFY(display("/run/user/1001/wayland-0", "", ""));
        QVERIFY(display("wayland-0", "", ""));
        QVERIFY(display("/run/user/1000/../1001/wayland-0", "", ""));
        QVERIFY(display("", "0", ""));
        QVERIFY(display("", ":x", ""));
        QVERIFY(display("", "a b:0", ""));
        QVERIFY(display("", ":0.", ""));
        QVERIFY(display("", "", "relative"));
    }

    void dangerousEnvFlag()
    {
        ItemArgs flagged = direct("/bin/sh");
        flagged.dangerousEnv = true;
        QVERIFY(!protocolError(feed({line("OPT", {"0", "allowDangerousEnv", "1"})}, {flagged})));
    }

    void duplicateSuffix()
    {
        const auto out = feed({line("UNIT", {"0", kSuffix0, b64encode("a")}), line("UNIT", {"1", kSuffix0, b64encode("b")})},
                              {direct("/bin/sh"), direct("/bin/sh")});
        QVERIFY(protocolError(out));
    }

    void secondRunAndSpecAfterRun()
    {
        // the first RUN is refused (cwd missing), so no process is started
        const std::string unit = line("UNIT", {"0", kSuffix0, b64encode("d")});
        const std::string cwd = line("CWD", {"0", b64encode("/no/such/dir")});
        auto out = feed({unit, cwd, line("RUN", {"0"}), line("RUN", {"0"})});
        QVERIFY(protocolError(out));
        out = feed({unit, cwd, line("RUN", {"0"}), line("ENV", {"0", b64encode("A=1")})});
        QVERIFY(protocolError(out));
    }

    void afterProtocolErrorNothingIsRead()
    {
        const auto out = feed({"bad", line("UNIT", {"0", kSuffix0, b64encode("d")}), "also bad"});
        int errors = 0;
        for (const std::string &l : out) {
            errors += l.rfind("ERROR", 0) == 0 ? 1 : 0;
        }
        QCOMPARE(errors, 1);
        // the un-run item is reported (no RUN will come)
        QVERIFY(std::find(out.begin(), out.end(), std::string("EXIT 0 failed 125\n")) != out.end());
    }

    void adoptSourceRefusal_data()
    {
        // As root sees it: the user's own file, or a root-owned one the user could read
        QTest::addColumn<unsigned>("uid");
        QTest::addColumn<unsigned>("gid");
        QTest::addColumn<unsigned>("mode");
        QTest::addColumn<bool>("inGroup"); // the invoking user is a member of gid
        QTest::addColumn<QString>("refusal"); // "" = may adopt
        const unsigned reg = S_IFREG;
        QTest::newRow("own script") << U << U << (reg | 0755) << true << QString();
        QTest::newRow("own file the owner may not read") << U << U << (reg | 0000) << true << QString();
        QTest::newRow("root program") << 0u << 0u << (reg | 0755) << false << QString();
        QTest::newRow("root script without exec bit") << 0u << 0u << (reg | 0644) << false << QString();
        QTest::newRow("root file for the user's group") << 0u << 42u << (reg | 0640) << true << QString();
        QTest::newRow("/etc/shadow (0000)") << 0u << 0u << (reg | 0000) << false
                                            << QStringLiteral("the source belongs to root and you cannot read it");
        QTest::newRow("/etc/shadow (0640 root:shadow)") << 0u << 42u << (reg | 0640) << false
                                                        << QStringLiteral("the source belongs to root and you cannot read it");
        QTest::newRow("root 0604, the user's group shut out") << 0u << 42u << (reg | 0604) << true
                                                              << QStringLiteral("the source belongs to root and you cannot read it");
        QTest::newRow("root key 0600") << 0u << 0u << (reg | 0600) << false << QStringLiteral("the source belongs to root and you cannot read it");
        QTest::newRow("another user's script") << 1001u << 1001u << (reg | 0755) << false << QStringLiteral("the source belongs to another user");
        QTest::newRow("directory") << U << U << unsigned(S_IFDIR | 0755) << true << QStringLiteral("the source is not a regular file");
        QTest::newRow("device") << 0u << 0u << unsigned(S_IFCHR | 0666) << false << QStringLiteral("the source is not a regular file");
    }
    void adoptSourceRefusal()
    {
        QFETCH(unsigned, uid);
        QFETCH(unsigned, gid);
        QFETCH(unsigned, mode);
        QFETCH(bool, inGroup);
        QFETCH(QString, refusal);
        struct stat st{};
        st.st_uid = uid;
        st.st_gid = gid;
        st.st_mode = static_cast<mode_t>(mode);
        st.st_size = 100;
        std::vector<gid_t> groups{NoPrivateGid};
        if (inGroup) {
            groups.push_back(gid);
        }
        QCOMPARE(QString::fromStdString(slbhelper::adoptSourceRefusal(st, tester(), groups)), refusal);
        // an invoking root may adopt anything regular
        Invoker root = tester();
        root.uid = 0;
        QCOMPARE(slbhelper::adoptSourceRefusal(st, root, {}).empty(), S_ISREG(st.st_mode));
    }

    void adoptSourceTooLarge()
    {
        struct stat st{};
        st.st_uid = U;
        st.st_mode = S_IFREG | 0755;
        st.st_size = 4LL * 1024 * 1024 * 1024;
        QVERIFY(slbhelper::adoptSourceRefusal(st, tester(), {}).empty());
        st.st_size += 1;
        QCOMPARE(slbhelper::adoptSourceRefusal(st, tester(), {}), std::string("the source is larger than 4 GiB"));
    }

    void adoptUserMaySearch()
    {
        // the directories on the way to the source must be searchable by the user
        struct stat d{};
        d.st_mode = S_IFDIR | 0700;
        d.st_uid = 0;
        d.st_gid = 0;
        QVERIFY(!slbhelper::adoptUserMay(d, tester(), {NoPrivateGid}, 1)); // /root
        d.st_mode = S_IFDIR | 0750;
        d.st_gid = 50;
        QVERIFY(!slbhelper::adoptUserMay(d, tester(), {NoPrivateGid}, 1)); // /opt/team 0750 root:team
        QVERIFY(slbhelper::adoptUserMay(d, tester(), {NoPrivateGid, 50}, 1));
        d.st_mode = S_IFDIR | 0711;
        QVERIFY(slbhelper::adoptUserMay(d, tester(), {NoPrivateGid}, 1));
        QVERIFY(!slbhelper::adoptUserMay(d, tester(), {NoPrivateGid}, 4));
        d.st_uid = U;
        d.st_mode = S_IFDIR | 0700;
        QVERIFY(slbhelper::adoptUserMay(d, tester(), {NoPrivateGid}, 1)); // the user's own 0700 home
    }

    void adoptUserMayWithAcl()
    {
        // what the kernel would grant the user. A folder the desktop mounts a drive in
        // (/media/<user>) is root:root 0750 and open to the user only through an ACL entry
        const auto acl = [](unsigned groupObj, unsigned mask, unsigned other, const std::vector<FakeFs::AclEntry> &named) {
            return FakeFs::aclWith(7, groupObj, mask, other, named);
        };
        struct stat d{};
        d.st_mode = S_IFDIR | 0750; // with an ACL the group bits show the mask
        d.st_uid = 0;
        d.st_gid = 0;
        const std::vector<gid_t> groups{NoPrivateGid, 50};
        QVERIFY(!slbhelper::adoptUserMay(d, tester(), groups, 1));
        QVERIFY(slbhelper::adoptUserMay(d, acl(0, 5, 0, {{0x02, 5, U}}), tester(), groups, 1));
        QVERIFY(slbhelper::adoptUserMay(d, acl(0, 5, 0, {{0x02, 5, U}}), tester(), groups, 4));
        // another user's entry gives this user nothing, nor does an entry the mask takes away
        QVERIFY(!slbhelper::adoptUserMay(d, acl(0, 5, 0, {{0x02, 5, 1001}}), tester(), groups, 1));
        QVERIFY(!slbhelper::adoptUserMay(d, acl(0, 4, 0, {{0x02, 5, U}}), tester(), groups, 1));
        // the user's own entry decides, even when a group or "other" would give more
        d.st_mode = S_IFDIR | 0755;
        QVERIFY(!slbhelper::adoptUserMay(d, acl(5, 5, 5, {{0x02, 0, U}, {0x08, 5, 50}}), tester(), groups, 1));
        // a group of the user: any one of its entries may grant it, and "other" then never counts
        d.st_mode = S_IFDIR | 0750;
        QVERIFY(slbhelper::adoptUserMay(d, acl(0, 5, 0, {{0x08, 5, 50}}), tester(), groups, 1));
        QVERIFY(!slbhelper::adoptUserMay(d, acl(0, 5, 0, {{0x08, 5, 51}}), tester(), groups, 1));
        d.st_mode = S_IFDIR | 0705;
        QVERIFY(!slbhelper::adoptUserMay(d, acl(0, 0, 5, {{0x08, 0, 50}}), tester(), groups, 1));
        QVERIFY(slbhelper::adoptUserMay(d, acl(0, 0, 5, {{0x08, 0, 51}}), tester(), groups, 1));
        // the mode bits alone would let the owning group's members in here (they show the mask,
        // which another user's entry raised); the group's own entry gives nothing
        struct stat f{};
        f.st_mode = S_IFREG | 0640;
        f.st_uid = 0;
        f.st_gid = 50;
        f.st_size = 100;
        QVERIFY(slbhelper::adoptUserMay(f, tester(), groups, 4));
        QVERIFY(!slbhelper::adoptUserMay(f, acl(0, 4, 0, {{0x02, 4, 1001}}), tester(), groups, 4));
        QCOMPARE(slbhelper::adoptSourceRefusal(f, acl(0, 4, 0, {{0x02, 4, 1001}}), tester(), groups),
                 std::string("the source belongs to root and you cannot read it"));
        // a root-owned file the user may read through an entry of their own
        f.st_gid = 0;
        f.st_mode = S_IFREG | 0640;
        QCOMPARE(slbhelper::adoptSourceRefusal(f, tester(), groups), std::string("the source belongs to root and you cannot read it"));
        QVERIFY(slbhelper::adoptSourceRefusal(f, acl(0, 4, 0, {{0x02, 4, U}}), tester(), groups).empty());
        // root's private files stay out of reach, with or without an ACL, and a list this code
        // cannot read leaves the decision to the mode bits
        f.st_mode = S_IFREG | 0600;
        QVERIFY(!slbhelper::adoptSourceRefusal(f, acl(0, 0, 0, {}), tester(), groups).empty());
        QVERIFY(!slbhelper::adoptUserMay(f, std::vector<unsigned char>{0xff}, tester(), groups, 4));
        QVERIFY(!slbhelper::adoptUserMay(f, std::vector<unsigned char>(12, 0x7f), tester(), groups, 4));
        // the owner and an invoking root are judged as before
        d.st_uid = U;
        d.st_mode = S_IFDIR | 0700;
        QVERIFY(slbhelper::adoptUserMay(d, acl(0, 0, 0, {{0x02, 0, U}}), tester(), groups, 1));
        Invoker root = tester();
        root.uid = 0;
        QVERIFY(slbhelper::adoptUserMay(f, acl(0, 0, 0, {}), root, {}, 4));
    }

    void adoptCopyMode_data()
    {
        // 0755 only when every user can reach and read the source
        QTest::addColumn<unsigned>("fileMode");
        QTest::addColumn<bool>("fileAcl");
        QTest::addColumn<QList<unsigned>>("dirModes"); // "/" first
        QTest::addColumn<unsigned>("privateGid");
        QTest::addColumn<unsigned>("mode");
        QTest::addColumn<unsigned>("gid");
        const QList<unsigned> open{0755, 0755, 0755};
        QTest::newRow("world readable, open directories") << 0755u << false << open << 1000u << 0755u << 0u;
        QTest::newRow("0644 script") << 0644u << false << open << 1000u << 0755u << 0u;
        QTest::newRow("0711 directories") << 0755u << false << QList<unsigned>{0755, 0711, 0711} << 1000u << 0755u << 0u;
        QTest::newRow("in a 0700 home") << 0755u << false << QList<unsigned>{0755, 0755, 0700} << 1000u << 0750u << 1000u;
        QTest::newRow("in /opt/team 0750") << 0755u << false << QList<unsigned>{0755, 0755, 0750} << 1000u << 0750u << 1000u;
        QTest::newRow("group shut out of a directory") << 0755u << false << QList<unsigned>{0755, 0705} << 1000u << 0750u << 1000u;
        QTest::newRow("0750 file") << 0750u << false << open << 1000u << 0750u << 1000u;
        QTest::newRow("0705 file, group shut out") << 0705u << false << open << 1000u << 0750u << 1000u;
        QTest::newRow("file with an ACL") << 0755u << true << open << 1000u << 0750u << 1000u;
        QTest::newRow("no private group") << 0700u << false << open << unsigned(-1) << 0700u << 0u;
    }
    void adoptCopyMode()
    {
        QFETCH(unsigned, fileMode);
        QFETCH(bool, fileAcl);
        QFETCH(QList<unsigned>, dirModes);
        QFETCH(unsigned, privateGid);
        QFETCH(unsigned, mode);
        QFETCH(unsigned, gid);
        bool reach = true;
        for (unsigned m : dirModes) {
            struct stat d{};
            d.st_mode = static_cast<mode_t>(S_IFDIR | m);
            reach = reach && slbhelper::adoptOthersMay(d, 1, false);
        }
        struct stat f{};
        f.st_mode = static_cast<mode_t>(S_IFREG | fileMode);
        const slbhelper::AdoptCopyMode c = slbhelper::adoptCopyMode(reach && slbhelper::adoptOthersMay(f, 4, fileAcl), privateGid);
        QCOMPARE(c.mode, mode);
        QCOMPARE(c.gid, gid);
        // an ACL on a directory keeps the copy private as well
        struct stat d{};
        d.st_mode = S_IFDIR | 0755;
        QVERIFY(!slbhelper::adoptOthersMay(d, 1, true));
    }

    // ---- Passwordless starts and approvals ----

    void cleanup()
    {
        slbhelper::setPasswordless(false);
        slbhelper::setSudoStateDir(slbsudoers::kStateDir, 0, true);
    }

    void approvalEnvFilters()
    {
        const auto env = slbhelper::approvalEnv({"ZED=1", "XDG_ACTIVATION_TOKEN=abc", "DESKTOP_STARTUP_ID=x", "LD_PRELOAD=/x.so", "A=2", "HOME=/home/u"}, false);
        // the root environment as the program gets it (fixed names, no dangerous ones), without the
        // per-start activation token, sorted
        QVERIFY(std::is_sorted(env.begin(), env.end()));
        auto has = [&env](const std::string &e) {
            return std::find(env.begin(), env.end(), e) != env.end();
        };
        QVERIFY(has("ZED=1"));
        QVERIFY(has("A=2"));
        QVERIFY(has("HOME=/root"));
        QVERIFY(!has("HOME=/home/u"));
        for (const std::string &e : env) {
            QVERIFY2(e.rfind("XDG_ACTIVATION_TOKEN=", 0) != 0 && e.rfind("DESKTOP_STARTUP_ID=", 0) != 0 && e.rfind("LD_PRELOAD=", 0) != 0, e.c_str());
        }
        QVERIFY(slbhelper::approvalEnv({"LD_PRELOAD=/x.so"}, true) != slbhelper::approvalEnv({}, true));
        ItemSpec spec;
        spec.nice = 5;
        spec.memoryMax = 1048576;
        spec.cpuWeight = 10;
        QCOMPARE(slbhelper::approvalLimits(spec), (std::vector<std::string>{"nice=5", "memorymax=1048576", "cpuweight=10"}));
    }

    void passwordlessRunsOnlyApproved()
    {
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\necho hi\n");
        Passwordless pw(w);
        // nothing approved: refused before anything else is checked or started (S44)
        auto msgs = pw.run(direct(item), {"FOO=1"});
        QCOMPARE(checks(msgs), QStringList{"refuse S44"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), item);
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 refused 0"));
        QCOMPARE(pw.started(), std::size_t(0));
        // approved exactly: starts, with the usual checks
        pw.approve(direct(item), {"FOO=1"});
        msgs = pw.run(direct(item), {"FOO=1"});
        QVERIFY(find(msgs, "STARTED"));
        QCOMPARE(pw.started(), std::size_t(1));
        // the per-start activation token and a variable the filter drops anyway do not matter
        msgs = pw.run(direct(item), {"FOO=1", "XDG_ACTIVATION_TOKEN=t-42", "LD_PRELOAD=/tmp/x.so"});
        QVERIFY(find(msgs, "STARTED"));
        // another environment, other arguments, another working folder, another limit: changed (S45)
        msgs = pw.run(direct(item), {"FOO=2"});
        QCOMPARE(checks(msgs), QStringList{"refuse S45"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), item + "\nenvironment\nFOO"); // and which variables
        ItemArgs more = direct(item);
        more.argv.push_back("--all");
        msgs = pw.run(more, {"FOO=1"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), item + "\narguments");
        msgs = pw.run(direct(item), {"FOO=1"}, "/");
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), item + "\nfolder");
        msgs = pw.run(direct(item), {"FOO=1"}, std::string(), {"nice", "5"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), item + "\nlimits");
        ItemArgs gui = direct(item);
        gui.gui = true;
        msgs = pw.run(gui, {"FOO=1"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), item + "\nwindow");
        // the program changed (its hash): changed, approve again
        w.file("tool", "#!/bin/sh\necho changed\n");
        msgs = pw.run(direct(item), {"FOO=1"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), item + "\ncontent");
        QCOMPARE(pw.started(), std::size_t(2));
    }

    void passwordlessNeedsProtectedFiles()
    {
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Passwordless pw(w);
        pw.approve(direct(item), {});
        QVERIFY(find(pw.run(direct(item), {}), "STARTED"));
        // the user can change it now: the approval no longer counts ("who can change it")
        w.fs.setOwner(item, U, U);
        auto msgs = pw.run(direct(item), {});
        QCOMPARE(checks(msgs), QStringList{"refuse S45"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), item + "\nprotection");
        // a user-owned script, never approved: not approved (approving makes the protected copy)
        const std::string mine = w.file("mine.sh", "#!/bin/sh\n", U, 0755);
        msgs = pw.run(direct(mine), {});
        QCOMPARE(checks(msgs), QStringList{"refuse S44"});
        // a writable parent directory counts like a writable file
        w.fs.setOwner(item, 0, 0);
        QVERIFY(find(pw.run(direct(item), {}), "STARTED"));
        w.fs.setMode(w.dir, 0777);
        msgs = pw.run(direct(item), {});
        QCOMPARE(checks(msgs), QStringList{"refuse S45"});
        QCOMPARE(pw.started(), std::size_t(2));
    }

    void passwordlessModes()
    {
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Passwordless pw(w);
        // no mode file: only approved programs (fail safe)
        QCOMPARE(checks(pw.run(direct(item), {})), QStringList{"refuse S44"});
        // "any": everything the user asks for starts, as before
        pw.mode("any\n");
        QVERIFY(find(pw.run(direct(item), {}), "STARTED"));
        const std::string mine = w.file("mine.sh", "#!/bin/sh\n", U, 0755);
        QVERIFY(find(pw.run(direct(mine), {}), "STARTED"));
        // a mode file others may change, or an unknown word, counts as "approved"
        pw.mode("any\n", 0666);
        QCOMPARE(checks(pw.run(direct(item), {})), QStringList{"refuse S44"});
        pw.mode("Any\n");
        QCOMPARE(checks(pw.run(direct(item), {})), QStringList{"refuse S44"});
        pw.mode("approved\n");
        QCOMPARE(checks(pw.run(direct(item), {})), QStringList{"refuse S44"});
        // a session with a password is not limited by the choice
        slbhelper::setPasswordless(false);
        QVERIFY(find(pw.run(direct(item), {}), "STARTED"));
        QCOMPARE(pw.started(), std::size_t(3));
    }

    void approveRecords()
    {
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Passwordless pw(w);
        // the session with a password records the approval and starts nothing
        auto msgs = pw.approve(direct(item), {"FOO=1"}, "/home/u/tool");
        const Message *approved = find(msgs, "APPROVED");
        QVERIFY(approved);
        QCOMPARE(approved->fields[0], std::string("0"));
        QCOMPARE(approved->fields[1].size(), std::size_t(16));
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 exited 0"));
        QCOMPARE(pw.started(), std::size_t(0));
        auto list = slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid()));
        QCOMPARE(list.size(), std::size_t(1));
        QCOMPARE(list[0].id, approved->fields[1]);
        QCOMPARE(list[0].key, std::string("/home/u/tool"));
        // the name from the command line the password dialog showed, never the channel's unit
        // description ("Super Launchbox: Tool" here), which nobody saw
        QCOMPARE(list[0].name, std::string("Tool (as the dialog showed it)"));
        QCOMPARE(list[0].file, item);
        QCOMPARE(list[0].argv, std::vector<std::string>{item});
        QCOMPARE(list[0].sha256.size(), std::size_t(64));
        QVERIFY(std::find(list[0].env.begin(), list[0].env.end(), "FOO=1") != list[0].env.end());
        QCOMPARE(list[0].cwd, w.dir);
        // the file is the root-owned list, readable by the user alone (its variables may hold
        // secrets): the tester has no private group, so an ACL entry names them (0600 where the
        // file system has no ACLs)
        struct stat st{};
        const std::string listPath = pw.stateDir() + "/" + slbsudoers::approvalsFileName(U);
        QCOMPARE(::stat(listPath.c_str(), &st), 0);
        if ((st.st_mode & 07777) == 0640) {
            unsigned char acl[256];
            const ssize_t n = ::getxattr(listPath.c_str(), "system.posix_acl_access", acl, sizeof acl);
            QCOMPARE(n, ssize_t(4 + 5 * 8));
            QCOMPARE(int(acl[4 + 8]), 0x02); // ACL_USER
            QCOMPARE(int(acl[4 + 8 + 2]), 4); // read only
            QCOMPARE(unsigned(acl[4 + 8 + 4]) | unsigned(acl[4 + 8 + 5]) << 8, U);
            QCOMPARE(int(acl[4 + 2 * 8 + 2]), 0); // the owning group: nothing
        } else {
            QCOMPARE(int(st.st_mode & 07777), 0600);
        }
        // the lock is a file of its own nobody else can open; a lock others hold on the folder no
        // longer keeps a change waiting
        QCOMPARE(::stat((pw.stateDir() + "/" + slbsudoers::lockFileName(U)).c_str(), &st), 0);
        QCOMPARE(int(st.st_mode & 07777), 0600);
        const int dirFd = ::open(pw.stateDir().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        QCOMPARE(::flock(dirFd, LOCK_EX), 0);
        // approving the same item again replaces its approval; another key adds one
        pw.approve(direct(item), {"FOO=2"}, "/home/u/tool");
        list = slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid()));
        QCOMPARE(list.size(), std::size_t(1));
        QVERIFY(std::find(list[0].env.begin(), list[0].env.end(), "FOO=2") != list[0].env.end());
        pw.approve(direct(item), {"FOO=1"}, "/home/u/other");
        QCOMPARE(slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid())).size(), std::size_t(2));
        // removal: one by id, then all; nothing else changes
        std::string error;
        QCOMPARE(slbhelper::removeApprovals(list[0].id, tester(), &error), 1);
        QCOMPARE(slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid())).size(), std::size_t(1));
        // removing nothing leaves the list as it is (no rewrite: a removal that changes nothing
        // cannot write back a list that someone removed meanwhile)
        const std::string listFile = pw.stateDir() + "/" + slbsudoers::approvalsFileName(U);
        struct stat before{}, after{};
        QCOMPARE(::stat(listFile.c_str(), &before), 0);
        QCOMPARE(slbhelper::removeApprovals("0123456789abcdef", tester(), &error), 0);
        QCOMPARE(::stat(listFile.c_str(), &after), 0);
        QCOMPARE(after.st_ino, before.st_ino);
        QCOMPARE(after.st_mtim.tv_nsec, before.st_mtim.tv_nsec);
        // a list that does not parse is replaced
        {
            const int fd = ::open(listFile.c_str(), O_WRONLY | O_APPEND | O_CLOEXEC);
            QVERIFY(fd >= 0);
            (void)!::write(fd, "garbage\n", 8);
            ::close(fd);
        }
        QCOMPARE(slbhelper::removeApprovals("0123456789abcdef", tester(), &error), 0);
        QCOMPARE(::stat(listFile.c_str(), &after), 0);
        QVERIFY(after.st_ino != before.st_ino);
        pw.approve(direct(item), {"FOO=1"}, "/home/u/other");
        QCOMPARE(slbhelper::removeApprovals("all", tester(), &error), 1);
        QVERIFY(slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid())).empty());
        ::close(dirFd);
        slbhelper::setSudoStateDir(pw.stateDir() + "/missing", unsigned(::getuid()), false);
        QCOMPARE(slbhelper::removeApprovals("all", tester(), &error), 0);
    }

    void approvalsReadableByPrivateGroup()
    {
        // with a private group (named like the user, no other members) the list is 0640 in that group
        World w;
        Passwordless pw(w);
        Invoker me = tester();
        me.gid = unsigned(::getgid());
        struct group *gr = ::getgrgid(me.gid);
        if (!gr || !gr->gr_name || (gr->gr_mem && gr->gr_mem[0])) {
            QSKIP("the test user's primary group is unknown or has members");
        }
        me.name = gr->gr_name;
        slbsudoers::Approval a;
        a.argv = {"/bin/true"};
        a.program = a.file = "/bin/true";
        a.sha256 = std::string(64, 'a');
        a.cwd = "/";
        a.key = "/k";
        std::string error;
        QVERIFY(slbhelper::recordApproval(a, me, &error));
        struct stat st{};
        QCOMPARE(::stat((pw.stateDir() + "/" + slbsudoers::approvalsFileName(U)).c_str(), &st), 0);
        QCOMPARE(int(st.st_mode & 07777), 0640);
        QCOMPARE(unsigned(st.st_gid), me.gid);
        QCOMPARE(slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid())).size(), std::size_t(1));
    }

    void approveRefusesUnprotected()
    {
        World w;
        const std::string mine = w.file("mine.sh", "#!/bin/sh\n", U, 0755);
        Passwordless pw(w);
        auto msgs = pw.approve(direct(mine), {});
        QCOMPARE(checks(msgs), QStringList{"refuse S46"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), mine);
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 refused 0"));
        // a runner the user can change (a venv's python) is not protected either
        const std::string script = w.file("x.py", "print(1)\n");
        const std::string venvPython = w.file("python3", "", U, 0755);
        ItemArgs a;
        a.argv = {venvPython, script};
        a.itemArgIndex = 1;
        msgs = pw.approve(a, {});
        QCOMPARE(checks(msgs), QStringList{"refuse S46"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), venvPython);
        // a shebang interpreter the user can change
        const std::string viaShebang = w.file("y.sh", "#!" + venvPython + "\n");
        msgs = pw.approve(direct(viaShebang), {});
        QCOMPARE(checks(msgs), QStringList{"refuse S46"});
        // a working folder that is gone
        const std::string item = w.file("tool", "#!/bin/sh\n");
        msgs = pw.approve(direct(item), {}, "/k", w.dir + "/gone");
        QCOMPARE(checks(msgs), QStringList{"refuse S34"});
        QVERIFY(slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid())).empty());
        QCOMPARE(pw.started(), std::size_t(0));
    }

    void approveRecordsWhatTheDialogShowed()
    {
        // the folder, variables and limits are on the authenticated command line (the password
        // dialog shows them); a channel that says otherwise (a program of the user replaced the
        // socket while the dialog was open) records nothing
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Passwordless pw(w);
        auto session = [&](const std::string &cwd, const std::vector<std::string> &env, const std::vector<std::string> &limits,
                           const std::vector<std::string> &sentLimit) {
            slbhelper::setPasswordless(false);
            CommandLine c = cmdFor({direct(item)});
            c.mode = CommandLine::Mode::Approve;
            c.approveKey = "/k";
            c.approveCwd = cwd;
            c.approveEnv = env;
            c.approveLimits = limits;
            Harness h;
            h.start(c, w.fs);
            std::vector<Message> msgs;
            if (h.next()) {
                pw.sendSpec(h, direct(item), {"FOO=1", "XDG_ACTIVATION_TOKEN=t"}, w.dir, sentLimit);
                h.send(line("RUN", {"0"}));
                while (const auto m = h.next()) { // up to EXIT, or the protocol error
                    msgs.push_back(*m);
                    if (m->verb == "EXIT" || m->verb == "ERROR") {
                        break;
                    }
                }
                h.send(line("BYE", {}));
                h.waitDone();
            }
            slbhelper::setPasswordless(true);
            return msgs;
        };
        auto refused = [](const std::vector<Message> &msgs) {
            return !find(msgs, "APPROVED");
        };
        QVERIFY(refused(session("/", {"FOO=1"}, {}, {})));
        QVERIFY(refused(session(w.dir, {"FOO=2"}, {}, {})));
        QVERIFY(refused(session(w.dir, {}, {}, {})));
        QVERIFY(refused(session(w.dir, {"FOO=1"}, {"nice=5"}, {})));
        QVERIFY(refused(session(w.dir, {"FOO=1"}, {}, {"nice", "5"})));
        QVERIFY(slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid())).empty());
        // the same values (the activation token is never recorded) are approved
        QVERIFY(find(session(w.dir, {"FOO=1"}, {"nice=5"}, {"nice", "5"}), "APPROVED"));
        const auto list = slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid()));
        QCOMPARE(list.size(), std::size_t(1));
        QCOMPARE(list[0].limits, std::vector<std::string>{"nice=5"});
        QCOMPARE(pw.started(), std::size_t(0));
    }

    void approveCopyMustBeTheItem()
    {
        // --adopt names a protected copy; the item must be exactly that copy
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Passwordless pw(w);
        CommandLine c = cmdFor({direct(item)});
        c.mode = CommandLine::Mode::Approve;
        c.approveKey = "/k";
        c.approveCwd = w.dir;
        c.adoptSrc = w.file("src.sh", "#!/bin/sh\n", U, 0755);
        c.adoptName = "src.sh-0123456789ab";
        Harness h;
        h.start(c, w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        const auto msgs = h.until("ERROR");
        QVERIFY(!msgs.empty());
        QCOMPARE(msgs.back().fields[0], std::string("proto"));
        QVERIFY(h.waitDone());
        QVERIFY(slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid())).empty());
    }

    void approveNeedsProtectedFolder()
    {
        // the working folder is part of what runs; one the user can change (the home folder a
        // .desktop item gets by default) would let programs running as the user plant files
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Passwordless pw(w);
        const std::string home = w.dir + "/home";
        w.fs.addDir(home, U, U, 0700);
        auto msgs = pw.approve(direct(item), {}, "/k", home);
        QCOMPARE(checks(msgs), QStringList{"refuse S46"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), home + "\nfolder");
        const std::string sticky = w.dir + "/shared";
        w.fs.addDir(sticky, 0, 0, 01777); // like /tmp: anybody may put files there
        QCOMPARE(checks(pw.approve(direct(item), {}, "/k", sticky)), QStringList{"refuse S46"});
        QVERIFY(slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid())).empty());
        // a protected folder reached through a link is approved by its real path, and starts there
        const std::string data = w.dir + "/data";
        w.fs.addDir(data, 0, 0, 0755);
        const std::string link = w.dir + "/current";
        w.fs.addSymlink(link, data);
        QVERIFY(find(pw.approve(direct(item), {}, "/k", link), "APPROVED"));
        QCOMPARE(slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid()))[0].cwd, data);
        QVERIFY(find(pw.run(direct(item), {}, link), "STARTED"));
        QCOMPARE(pw.lastRequests.size(), std::size_t(1));
        QCOMPARE(pw.lastRequests[0].cwd, data);
        // the link now leads to a folder the user can change: not the approved folder any more
        w.fs.remove(link);
        w.fs.addSymlink(link, home);
        msgs = pw.run(direct(item), {}, link);
        QCOMPARE(checks(msgs), QStringList{"refuse S45"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), item + "\nfolder,protection");
        QCOMPARE(pw.started(), std::size_t(1));
    }

    void approveRefusesDangerousVariables()
    {
        // with dangerous variables allowed, LD_PRELOAD and the like would reach the approved
        // program, and the files they name stay the user's: never approved
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Passwordless pw(w);
        slbhelper::setPasswordless(false);
        auto approveWith = [&w, &item](const std::vector<std::string> &env) {
            ItemArgs a = direct(item);
            a.dangerousEnv = true;
            CommandLine c = cmdFor({a});
            c.mode = CommandLine::Mode::Approve;
            c.approveKey = "/k";
            c.approveCwd = w.dir;
            c.approveEnv = env;
            Harness h;
            h.start(c, w.fs);
            std::vector<Message> msgs;
            if (h.next()) {
                h.spec(0, kSuffix0, w.dir, 0, env);
                h.send(line("OPT", {"0", "allowDangerousEnv", "1"}));
                h.send(line("RUN", {"0"}));
                msgs = h.until("EXIT", "0");
                h.send(line("BYE", {}));
                h.waitDone();
            }
            return msgs;
        };
        auto msgs = approveWith({"FOO=1", "LD_PRELOAD=/home/u/evil.so", "PYTHONPATH=/home/u/lib"});
        QCOMPARE(checks(msgs), QStringList{"refuse S46"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), std::string("LD_PRELOAD,PYTHONPATH\nenvironment"));
        QVERIFY(slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid())).empty());
        // the flag alone, with no dangerous variable, changes nothing that runs
        QVERIFY(find(approveWith({"FOO=1"}), "APPROVED"));
    }

    void passwordlessNeverOpensUnprotectedFiles()
    {
        // describeItem opens only a protected regular file: a FIFO or a file the user can change is
        // never opened as root (it would block, or be a device), and is refused as not approved
        World w;
        Passwordless pw(w);
        const std::string fifo = w.dir + "/pipe";
        QCOMPARE(::mkfifo(fifo.c_str(), 0600), 0);
        w.fs.addFifo(fifo, U, U, 0600);
        auto msgs = pw.run(direct(fifo), {});
        QCOMPARE(checks(msgs), QStringList{"refuse S44"});
        w.fs.setOwner(fifo, 0, 0);
        msgs = pw.run(direct(fifo), {});
        QCOMPARE(checks(msgs), QStringList{"refuse S44"});
        QCOMPARE(pw.started(), std::size_t(0));
        // an approval session refuses it too, as not protected or not a regular file
        QCOMPARE(checks(pw.approve(direct(fifo), {})), QStringList{"refuse S46"});
    }

    void passwordlessStopsOnlyWithTermOrKill()
    {
        // without a password the caller may only end the program, not send it other signals
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        Passwordless pw(w);
        pw.mode("any\n");
        Harness h;
        h.runner.fallback.lifeMs = 1500;
        h.start(cmdFor({direct(item)}), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        QVERIFY(!h.until("STARTED", "0").empty());
        h.send(line("STOP", {"0", "10"}));
        const auto msgs = h.until("ERROR");
        QVERIFY(!msgs.empty());
        QCOMPARE(msgs.back().fields[0], std::string("proto"));
        QVERIFY(h.waitDone()); // a protocol error ends the session once the item is done
        std::lock_guard<std::mutex> lock(h.runner.mutex);
        for (const auto &sent : h.runner.signalLog) {
            QVERIFY(sent.second != 10);
        }
    }

    void activationTokenOnlyForWindows()
    {
        // the token reaches only an item with windows, and only as a plain token
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        auto envOf = [&w](const ItemArgs &args, const std::vector<std::string> &env) {
            Harness h;
            h.start(cmdFor({args}), w.fs);
            std::vector<std::string> out;
            if (h.next()) {
                h.spec(0, kSuffix0, w.dir, 0, env);
                if (args.gui) {
                    h.send(line("DISPLAY", {"0", b64encode(""), b64encode(""), b64encode("")}));
                }
                h.send(line("RUN", {"0"}));
                h.until("EXIT", "0");
                h.send(line("BYE", {}));
                h.waitDone();
                if (!h.runner.requests.empty()) {
                    out = h.runner.requests[0].envp;
                }
            }
            return out;
        };
        auto has = [](const std::vector<std::string> &env, const std::string &e) {
            return std::find(env.begin(), env.end(), e) != env.end();
        };
        const std::vector<std::string> tokens{"XDG_ACTIVATION_TOKEN=kwin-42_a.b", "DESKTOP_STARTUP_ID=host-1-2_TIME3"};
        auto env = envOf(direct(item), tokens);
        QVERIFY(!env.empty());
        QVERIFY(!has(env, tokens[0]));
        QVERIFY(!has(env, tokens[1]));
        ItemArgs gui = direct(item);
        gui.gui = true;
        env = envOf(gui, tokens);
        QVERIFY(has(env, tokens[0]));
        QVERIFY(has(env, tokens[1]));
        env = envOf(gui, {"XDG_ACTIVATION_TOKEN=a b", "DESKTOP_STARTUP_ID=" + std::string(300, 'x')});
        for (const std::string &e : env) {
            QVERIFY2(e.rfind("XDG_ACTIVATION_TOKEN=", 0) != 0 && e.rfind("DESKTOP_STARTUP_ID=", 0) != 0, e.c_str());
        }
    }

    void elfLoadPaths()
    {
        // what the loader reads besides the file: the interpreter, RPATH/RUNPATH and needed paths
        for (const bool is64 : {true, false}) {
            for (const bool little : {true, false}) {
                const auto e = elfOf(elfImage("/lib64/ld-linux-x86-64.so.2", {"/opt/a:$ORIGIN/../lib"}, {"/home/u/build/lib", ""},
                                              {"libc.so.6", "/home/u/libx.so", "sub/liby.so"}, is64, little));
                QVERIFY(e);
                QVERIFY(!e->damaged);
                QCOMPARE(e->interpreter, std::string("/lib64/ld-linux-x86-64.so.2"));
                QCOMPARE(e->searchFolders, (std::vector<std::string>{"/opt/a", "$ORIGIN/../lib", "/home/u/build/lib", ""}));
                QCOMPARE(e->neededPaths, (std::vector<std::string>{"/home/u/libx.so", "sub/liby.so"}));
            }
        }
        // a static program: nothing
        auto e = elfOf(elfImage("", {}, {}, {}));
        QVERIFY(e && !e->damaged && e->interpreter.empty() && e->searchFolders.empty());
        // not ELF at all
        QVERIFY(!elfOf("#!/bin/sh\n"));
        // cut short: damaged, never approved
        const std::string full = elfImage("/lib/ld.so", {}, {"/x"}, {});
        for (const std::size_t cut : {std::size_t(20), std::size_t(100), full.size() - 4}) {
            e = elfOf(full.substr(0, cut));
            QVERIFY2(e && e->damaged, qPrintable(QString::number(cut)));
        }
        // what ld.so reads is checked, not what PT_DYNAMIC's offset and size say: the section at
        // PT_DYNAMIC's address, up to DT_NULL
        const std::string run = "/home/u/build/lib";
        {
            DynProgram p({run}, {{29, 0}});
            e = elfOf(p.e.bytes());
            QVERIFY(e && !e->damaged);
            QCOMPARE(e->searchFolders, std::vector<std::string>{run});
            p.dynamic().filesz = p.dynamic().memsz = 0; // only the size says "empty"
            e = elfOf(p.e.bytes());
            QVERIFY(e && !e->damaged);
            QCOMPARE(e->searchFolders, std::vector<std::string>{run});
        }
        {
            // the offset names a copy without RUNPATH, the address the original
            DynProgram p({run}, {{29, 0}});
            std::string copy = p.e.data.substr(p.dynOff, p.dynSize);
            copy.replace(0, 8, ElfParts::word(21)); // DT_DEBUG
            p.dynamic().offset = p.e.append(copy);
            p.grow();
            e = elfOf(p.e.bytes());
            QVERIFY(e && e->damaged);
        }
        {
            // a second PT_DYNAMIC (ld.so takes the last one)
            DynProgram p({run}, {{29, 0}}, 1);
            std::string copy = p.e.data.substr(p.dynOff, p.dynSize);
            copy.replace(0, 8, ElfParts::word(21));
            const std::uint64_t second = p.e.append(copy);
            p.grow();
            p.e.ph.push_back({2, second, ElfParts::base + second, copy.size(), copy.size()});
            e = elfOf(p.e.bytes());
            QVERIFY(e && e->damaged);
        }
        {
            // no DT_NULL in the file part of the segment (ld.so would read on into zeros or beyond)
            DynProgram p({run}, {{29, 0}});
            p.load().filesz = p.e.data.size() - 16;
            e = elfOf(p.e.bytes());
            QVERIFY(e && e->damaged);
        }
        {
            // the dynamic section in the zero-filled part of its segment
            DynProgram p({run}, {{29, 0}});
            p.load().filesz = p.dynOff;
            e = elfOf(p.e.bytes());
            QVERIFY(e && e->damaged);
        }
        {
            // a string running into the zero-filled part (no NUL in the file part)
            DynProgram p({run}, {{29, 0}});
            p.load().filesz = p.strOff + 5;
            e = elfOf(p.e.bytes());
            QVERIFY(e && e->damaged);
        }
        {
            // strings found through another segment: read there, at the address's file offset
            DynProgram p({"x"}, {{29, 0}}, 1);
            const std::string strings = std::string(16, '\0') + run + '\0';
            const std::uint64_t other = p.e.append(strings, 4096);
            const std::uint64_t addr = 0x800000;
            p.e.ph.push_back({1, other, addr, strings.size(), strings.size()});
            p.e.data.replace(p.dynOff, p.dynSize, ElfParts::dyn({{29, 16}, {5, addr}, {10, strings.size()}, {0, 0}}));
            e = elfOf(p.e.bytes());
            QVERIFY(e && !e->damaged);
            QCOMPARE(e->searchFolders, std::vector<std::string>{run});
        }
        {
            // a later PT_LOAD over the strings: the loader maps other bytes there
            DynProgram p({run}, {{29, 0}}, 1);
            const std::uint64_t other = p.e.append("/tmp" + std::string(64, '\0'));
            p.e.ph.push_back({1, other, ElfParts::base + p.strOff, 68, 68});
            e = elfOf(p.e.bytes());
            QVERIFY(e && e->damaged);
        }
        {
            // two segments on one page: fine with the same offset - address (the bytes are the same
            // either way); not with another one (the later mapping replaces the earlier one's bytes on
            // that page) or with the first one's zero fill on that page
            DynProgram p({run}, {{29, 0}}, 1);
            const std::uint64_t end = p.e.data.size();
            p.e.append(std::string(32, 'p'), 1);
            const std::uint64_t other = p.e.append(std::string(64, 'x'));
            p.e.ph.push_back({1, other, ElfParts::base + other, 64, 64});
            e = elfOf(p.e.bytes());
            QVERIFY(e && !e->damaged);
            p.e.ph.back().vaddr = ElfParts::base + other + 0x40;
            e = elfOf(p.e.bytes());
            QVERIFY(e && e->damaged);
            p.e.ph.back().vaddr = ElfParts::base + other + 0x1000; // the next page
            e = elfOf(p.e.bytes());
            QVERIFY(e && !e->damaged);
            p.e.ph.back().vaddr = ElfParts::base + other;
            p.load().filesz = end;
            p.load().memsz = other;
            e = elfOf(p.e.bytes());
            QVERIFY(e && e->damaged);
        }
        {
            // PT_PHDR that makes ld.so take another load address; a header table outside the segments
            DynProgram p({run}, {{29, 0}});
            p.e.ph[0].vaddr += 0x1000;
            e = elfOf(p.e.bytes());
            QVERIFY(e && e->damaged);
            DynProgram q({run}, {{29, 0}});
            q.load().offset = 0x100;
            q.load().vaddr = ElfParts::base + 0x100;
            q.load().filesz = q.load().memsz = q.e.data.size() - 0x100;
            e = elfOf(q.e.bytes());
            QVERIFY(e && e->damaged);
        }
        {
            // a PT_LOAD outside the file, with an offset that wraps around, or more file than memory
            DynProgram p({run}, {{29, 0}}, 1);
            p.e.ph.push_back({1, ~std::uint64_t(0) - 0xfff, 0x900000, 0x2000, 0x2000});
            e = elfOf(p.e.bytes());
            QVERIFY(e && e->damaged);
            p.e.ph.back() = {1, 0, 0x900000, p.e.data.size() + 1, p.e.data.size() + 1};
            e = elfOf(p.e.bytes());
            QVERIFY(e && e->damaged);
            p.e.ph.back() = {1, 0, 0x900000, 16, 8};
            e = elfOf(p.e.bytes());
            QVERIFY(e && e->damaged);
        }
        // a regression input from fuzzing (UBSan: an unsigned wrap)
        e = elfOf(QByteArray::fromBase64("f0VMRgIBAQAAAAAAAAAAAAIAPgABAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAEAAOAACAAAAAAAAAAEAAAAFAAAAAPD///////8AAEAA"
                                          "AAAAAAAAQAAAAAAAACAAAAAAAAAAIAAAAAAAAAAQAAAAAAAAAgAAAAYAAADIAAAAAAAAAMgAQAAAAAAAAAAAAAAAAABAAAAAAAAAAEAAAAAAAAAACAAAAAAAAAAA"
                                          "L2hvbWUvdS9idWlsZC9saWIAAAAAAAAdAAAAAAAAAAEAAAAAAAAABQAAAAAAAACwEEAAAAAAAAoAAAAAAAAAEwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
                      .toStdString());
        QVERIFY(e && e->damaged);
        // audit and filter libraries: glibc loads them from the program itself
        {
            DynProgram p({"/home/u/build/libaudit.so", "libfirst.so:/home/u/lib/b.so", "/opt/f.so", "lib/aux.so", "libc.so.6"},
                         {{0x6ffffefc, 0}, {0x6ffffefb, 1}, {0x7fffffff, 2}, {0x7ffffffd, 3}, {0x7ffffffd, 4}});
            e = elfOf(p.e.bytes());
            QVERIFY(e && !e->damaged);
            QCOMPARE(e->otherLibraries, (std::vector<std::string>{"/home/u/build/libaudit.so", "libfirst.so:/home/u/lib/b.so", "/home/u/lib/b.so",
                                                                  "/opt/f.so", "lib/aux.so"}));
        }
        // names with a dynamic string token but no '/': glibc expands the token first and then
        // opens the result as a path ("$ORIGIN.so" = the file next to the program's folder), so
        // they are listed like paths; plain names are searched in the library folders and are not
        {
            DynProgram p({"$ORIGIN.so", "libc.so.6", "${ORIGIN}x.so", "$LIB.so", "$PLATFORM", "lib$x.so", "$ORIGIN.f"},
                         {{1, 0}, {1, 1}, {1, 2}, {1, 3}, {1, 4}, {1, 5}, {0x7fffffff, 6}, {0x7ffffffd, 0}, {0x6ffffefc, 1}});
            e = elfOf(p.e.bytes());
            QVERIFY(e && !e->damaged);
            QCOMPARE(e->neededPaths, (std::vector<std::string>{"$ORIGIN.so", "${ORIGIN}x.so", "$LIB.so", "$PLATFORM", "lib$x.so"}));
            QCOMPARE(e->otherLibraries, (std::vector<std::string>{"$ORIGIN.f", "$ORIGIN.so"}));
        }
        // the real programs of this system read as they are, never damaged
        for (const char *path : {"/bin/sh", "/usr/bin/env", "/usr/bin/true"}) {
            const int fd = ::open(path, O_RDONLY | O_CLOEXEC);
            if (fd < 0) {
                continue;
            }
            const auto real = slbsafety::readElfLoadPaths(fd);
            ::close(fd);
            QVERIFY2(!real || !real->damaged, path);
        }
        // $ORIGIN in both spellings; $LIB and $PLATFORM depend on the machine
        QCOMPARE(slbsafety::expandOrigin("$ORIGIN/../lib", "/opt/x/bin").value(), std::string("/opt/x/bin/../lib"));
        QCOMPARE(slbsafety::expandOrigin("${ORIGIN}/lib", "/opt").value(), std::string("/opt/lib"));
        QCOMPARE(slbsafety::expandOrigin("lib", "/opt").value(), std::string("lib"));
        QVERIFY(!slbsafety::expandOrigin("/usr/$LIB", "/opt"));
        QVERIFY(!slbsafety::expandOrigin("$ORIGINAL/x", "/opt"));
    }

    void approveChecksWhatTheLoaderReads()
    {
        // a protected program can still load code from a folder the user can change (the
        // RUNPATH a build tree gives its programs, kept by the protected copy); such a program is
        // never approved, and an approved one stops starting when such a folder appears
        World w;
        Passwordless pw(w);
        const std::string libs = w.dir + "/libs";
        w.fs.addDir(libs, U, U, 0755);
        const std::string prog = w.file("prog", elfImage("/bin/sh", {}, {"$ORIGIN/libs"}, {"libc.so.6"}));
        auto msgs = pw.approve(direct(prog), {});
        QCOMPARE(checks(msgs), QStringList{"refuse S46"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), libs);
        QVERIFY(slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid())).empty());
        // a protected folder (or one only root could create) is fine
        w.fs.setOwner(libs, 0, 0);
        const std::string prog2 = w.file("prog2", elfImage("/bin/sh", {w.dir + "/not-yet"}, {"$ORIGIN/libs"}, {}));
        QVERIFY(find(pw.approve(direct(prog2), {}), "APPROVED"));
        QVERIFY(find(pw.run(direct(prog2), {}), "STARTED"));
        // the folder becomes the user's: the approved, unchanged program no longer starts
        w.fs.setOwner(libs, U, U);
        msgs = pw.run(direct(prog2), {});
        QCOMPARE(checks(msgs), QStringList{"refuse S45"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), prog2 + "\nprotection");
        w.fs.setOwner(libs, 0, 0);
        // a folder that does not exist yet below a folder the user can change
        const std::string home = w.dir + "/home";
        w.fs.addDir(home, U, U, 0755);
        const std::string prog3 = w.file("prog3", elfImage("/bin/sh", {}, {home + "/build/lib"}, {}));
        msgs = pw.approve(direct(prog3), {});
        QCOMPARE(checks(msgs), QStringList{"refuse S46"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), home + "/build/lib");
        // the CPU-level folders ld.so searches below a library folder count too
        w.fs.addDir(w.dir + "/libs/glibc-hwcaps", 0, 0, 0755);
        w.fs.addDir(w.dir + "/libs/glibc-hwcaps/x86-64-v3", U, U, 0755);
        msgs = pw.approve(direct(w.file("prog2b", elfImage("/bin/sh", {}, {"$ORIGIN/libs"}, {}))), {});
        QCOMPARE(checks(msgs), QStringList{"refuse S46"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), w.dir + "/libs/glibc-hwcaps/x86-64-v3");
        w.fs.setOwner(w.dir + "/libs/glibc-hwcaps/x86-64-v3", 0, 0);
        QVERIFY(find(pw.approve(direct(w.file("prog2c", elfImage("/bin/sh", {}, {"$ORIGIN/libs"}, {}))), {}), "APPROVED"));
        // a sticky folder anybody may write (like /tmp) as a library folder
        const std::string shared = w.dir + "/shared";
        w.fs.addDir(shared, 0, 0, 01777);
        QCOMPARE(checks(pw.approve(direct(w.file("prog4", elfImage("/bin/sh", {}, {shared}, {}))), {})), QStringList{"refuse S46"});
        // an interpreter or a library named by its path that the user can change
        const std::string myLoader = w.file("ld.so", "", U, 0755);
        msgs = pw.approve(direct(w.file("prog5", elfImage(myLoader, {}, {}, {}))), {});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), myLoader);
        const std::string myLib = w.file("libmine.so", "", U, 0644);
        msgs = pw.approve(direct(w.file("prog6", elfImage("/bin/sh", {}, {}, {myLib}))), {});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), myLib);
        // a relative RUNPATH counts from the working folder
        msgs = pw.approve(direct(w.file("prog7", elfImage("/bin/sh", {}, {"home"}, {}))), {});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), home);
        // a machine-dependent folder or a damaged file is never approved
        QCOMPARE(checks(pw.approve(direct(w.file("prog8", elfImage("/bin/sh", {}, {"/usr/$LIB"}, {}))), {})), QStringList{"refuse S01"});
        const std::string cut = elfImage("/bin/sh", {}, {"/x"}, {});
        QCOMPARE(checks(pw.approve(direct(w.file("prog9", cut.substr(0, cut.size() - 4))), {})), QStringList{"refuse S01"});
        // the program of an item (not the item file) is checked the same way
        const std::string runner = w.file("runner", elfImage("/bin/sh", {}, {home}, {}));
        ItemArgs a;
        a.argv = {runner, w.file("data.txt", "x\n")};
        a.itemArgIndex = 1;
        msgs = pw.approve(a, {});
        QCOMPARE(checks(msgs), QStringList{"refuse S46"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), home);
        QCOMPARE(slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid())).size(), std::size_t(1));
        QCOMPARE(pw.started(), std::size_t(1));
    }

    void approveChecksAuditAndNeededPaths()
    {
        // audit and filter libraries (glibc loads them from the program) and needed paths
        // with $ORIGIN, which the loader expands like a folder
        World w;
        Passwordless pw(w);
        const std::string libs = w.dir + "/libs";
        w.fs.addDir(libs, U, U, 0755);
        auto program = [&w](const std::string &name, const std::vector<std::string> &strings, const std::vector<std::pair<std::uint64_t, std::size_t>> &tags) {
            return w.file(name, DynProgram(strings, tags, 0, "/bin/sh").e.bytes());
        };
        auto refusedFor = [&pw](const std::string &prog) {
            const auto msgs = pw.approve(direct(prog), {});
            const Message *c = find(msgs, "CHECK");
            return c ? QString::fromStdString(c->fields[2] + " " + b64decode(c->fields[3]).value_or("")) : QString();
        };
        QCOMPARE(refusedFor(program("audit", {libs + "/libaudit.so"}, {{0x6ffffefc, 0}})), QString::fromStdString("S46 " + libs + "/libaudit.so"));
        QCOMPARE(refusedFor(program("depaudit", {"libfirst.so:" + libs + "/b.so"}, {{0x6ffffefb, 0}})), QString::fromStdString("S46 " + libs + "/b.so"));
        QCOMPARE(refusedFor(program("filter", {libs + "/f.so"}, {{0x7fffffff, 0}})), QString::fromStdString("S46 " + libs + "/f.so"));
        QCOMPARE(refusedFor(program("audit-origin", {"$ORIGIN/a.so"}, {{0x6ffffefc, 0}})).left(4), QStringLiteral("S01 "));
        // "$ORIGIN/libs/libx.so" is the folder of the program, not a folder named "$ORIGIN"
        QCOMPARE(refusedFor(program("needed-origin", {"$ORIGIN/libs/libx.so"}, {{1, 0}})), QString::fromStdString("S46 " + libs + "/libx.so"));
        QCOMPARE(refusedFor(program("needed-lib", {"$LIB/libx.so"}, {{1, 0}})).left(4), QStringLiteral("S01 "));
        // a token without a '/': "$ORIGIN.so" of <dir>/app/prog is <dir>/app.so (glibc expands it
        // before it looks for a '/'), never a name searched in the library folders
        const std::string app = w.dir + "/app";
        ::mkdir(app.c_str(), 0755);
        w.fs.addDir(app, 0, 0, 0755);
        const std::string appSo = w.file("app.so", "", U, 0644);
        QCOMPARE(refusedFor(program("app/dst", {"$ORIGIN.so"}, {{1, 0}})), QString::fromStdString("S46 " + appSo));
        QCOMPARE(refusedFor(program("app/dst-curly", {"${ORIGIN}.so"}, {{1, 0}})), QString::fromStdString("S46 " + appSo));
        // machine-dependent tokens, a '$' that is no token, and any token in an audit or filter name
        QCOMPARE(refusedFor(program("dst-lib", {"$LIB.so"}, {{1, 0}})).left(4), QStringLiteral("S01 "));
        QCOMPARE(refusedFor(program("dst-platform", {"$PLATFORM"}, {{1, 0}})).left(4), QStringLiteral("S01 "));
        QCOMPARE(refusedFor(program("dst-other", {"$ORIGINAL.so"}, {{1, 0}})).left(4), QStringLiteral("S01 "));
        QCOMPARE(refusedFor(program("dst-filter", {"$ORIGIN.so"}, {{0x7fffffff, 0}})).left(4), QStringLiteral("S01 "));
        QCOMPARE(refusedFor(program("dst-aux", {"$ORIGIN.so"}, {{0x7ffffffd, 0}})).left(4), QStringLiteral("S01 "));
        QCOMPARE(refusedFor(program("dst-audit", {"$ORIGIN.so"}, {{0x6ffffefc, 0}})).left(4), QStringLiteral("S01 "));
        // the same file protected: approved
        w.fs.setOwner(appSo, 0, 0);
        QVERIFY(find(pw.approve(direct(program("app/dst-ok", {"$ORIGIN.so"}, {{1, 0}})), {}), "APPROVED"));
        // protected ones (root's folders, or not there and only root could create them) are fine
        w.fs.setOwner(libs, 0, 0);
        QVERIFY(find(pw.approve(direct(program("fine", {"$ORIGIN/libs/libx.so", "/usr/lib/audit.so"}, {{1, 0}, {0x6ffffefc, 1}})), {}), "APPROVED"));
        QCOMPARE(pw.started(), std::size_t(0));
    }

    void approveChecksWhatRunnersAreGiven()
    {
        // env's NAME=VALUE words and -C folder, in a shebang line or as argv[0], and paths in a
        // runner's options, are checked like variables and folders: otherwise a program running as
        // the user changes a module in such a folder after the approval and the next passwordless
        // start runs it as root
        World w;
        Passwordless pw(w);
        w.fs.addFile("/usr/bin/perl", 0, 0, 0755);
        const std::string mine = w.dir + "/mine";
        w.fs.addDir(mine, U, U, 0755);
        int n = 0;
        auto script = [&w, &n](const std::string &line) {
            return w.file("s" + std::to_string(n++), line + "\nprint('x')\n");
        };
        auto verdict = [&pw](const ItemArgs &a) {
            const auto msgs = pw.approve(a, {});
            if (find(msgs, "APPROVED")) {
                return QStringLiteral("APPROVED");
            }
            const Message *c = find(msgs, "CHECK");
            return c ? QString::fromStdString(c->fields[2] + " " + b64decode(c->fields[3]).value_or("")) : QStringLiteral("?");
        };
        auto shebang = [&](const std::string &line) {
            return verdict(direct(script(line)));
        };
        // the plain forms stay approvable
        QCOMPARE(shebang("#!/usr/bin/env python3"), QStringLiteral("APPROVED"));
        QCOMPARE(shebang("#!/usr/bin/env -S python3 -u"), QStringLiteral("APPROVED"));
        QCOMPARE(shebang("#!/usr/bin/env -S LANG=C python3"), QStringLiteral("APPROVED"));
        QCOMPARE(shebang("#!/usr/bin/perl -w"), QStringLiteral("APPROVED"));
        // a path the user can change, in a variable env sets, in its folder or in an option
        QCOMPARE(shebang("#!/usr/bin/env -S PYTHONPATH=" + mine + " python3"), QString::fromStdString("S46 " + mine));
        QCOMPARE(shebang("#!/usr/bin/env -SPYTHONPATH=" + mine + " python3"), QString::fromStdString("S46 " + mine));
        QCOMPARE(shebang("#!/usr/bin/env -S EDITOR=" + mine + "/ed python3"), QString::fromStdString("S46 " + mine + "/ed"));
        QCOMPARE(shebang("#!/usr/bin/env -S -C " + mine + " python3"), QString::fromStdString("S46 " + mine + "\nfolder"));
        QCOMPARE(shebang("#!/usr/bin/env -S --ch=" + mine + " python3"), QString::fromStdString("S46 " + mine + "\nfolder"));
        QCOMPARE(shebang("#!/usr/bin/env -S -iC" + mine + " python3"), QString::fromStdString("S46 " + mine + "\nfolder"));
        QCOMPARE(shebang("#!/usr/bin/perl " + mine + "/lib.pl"), QString::fromStdString("S46 " + mine + "/lib.pl"));
        // words are never taken apart: a path glued to an option, after a '=', or inside code is
        // what the program reads by itself, which an approval cannot cover (the dialog says so)
        QCOMPARE(shebang("#!/usr/bin/perl -I" + mine + "/lib"), QStringLiteral("APPROVED"));
        QCOMPARE(shebang("#!/usr/bin/env -S python3 -X pycache_prefix=" + mine), QStringLiteral("APPROVED"));
        // a variable that can change what any program does: never approved (as for the item's own)
        QCOMPARE(shebang("#!/usr/bin/env -S PYTHONPATH=/usr/lib/python3 python3"), QStringLiteral("S46 PYTHONPATH\nenvironment"));
        QCOMPARE(shebang("#!/usr/bin/env -S LD_PRELOAD=/usr/lib/x.so python3"), QStringLiteral("S46 LD_PRELOAD\nenvironment"));
        // what env makes of quotes, escapes, ${VAR} or an unknown option is not modelled: not readable
        QCOMPARE(shebang("#!/usr/bin/env -S python3 -c 'import mod'").left(4), QStringLiteral("S01 "));
        QCOMPARE(shebang("#!/usr/bin/env -S python3 ${HOME}/x").left(4), QStringLiteral("S01 "));
        QCOMPARE(shebang("#!/usr/bin/env --frobnicate python3").left(4), QStringLiteral("S01 "));
        QCOMPARE(shebang("#!/usr/bin/env -S --c=/ python3"), QStringLiteral("APPROVED")); // a unique prefix of --chdir, to a protected folder

        // argv: env as the program, and the words before the item
        const std::string item = w.file("item.py", "print('x')\n");
        auto args = [](const std::vector<std::string> &argv, int itemIndex) {
            ItemArgs a;
            a.argv = argv;
            a.itemArgIndex = itemIndex;
            return a;
        };
        QCOMPARE(verdict(args({"/usr/bin/env", "LANG=C", "/usr/bin/python3", item}, 3)), QStringLiteral("APPROVED"));
        QCOMPARE(verdict(args({"/usr/bin/env", "python3", item}, 2)), QStringLiteral("APPROVED"));
        QCOMPARE(verdict(args({"/usr/bin/env", "LD_PRELOAD=" + mine + "/x.so", item}, 2)), QString::fromStdString("S46 " + mine + "/x.so"));
        QCOMPARE(verdict(args({"/usr/bin/env", "LD_PRELOAD=/usr/lib/x.so", item}, 2)), QStringLiteral("S46 LD_PRELOAD\nenvironment"));
        QCOMPARE(verdict(args({"/usr/bin/env", "-C", mine, "/usr/bin/python3", item}, 4)), QString::fromStdString("S46 " + mine + "\nfolder"));
        QCOMPARE(verdict(args({"/usr/bin/env", "--chdir=" + mine, item}, 2)), QString::fromStdString("S46 " + mine + "\nfolder"));
        QCOMPARE(verdict(args({"/usr/bin/python3", mine + "/evil.py", item}, 2)), QString::fromStdString("S46 " + mine + "/evil.py"));
        QCOMPARE(verdict(args({"/usr/bin/env", "/usr/bin/python3", "-I", mine, item}, 4)), QString::fromStdString("S46 " + mine));
        QCOMPARE(verdict(args({"/usr/bin/env", "/usr/bin/python3", "-I" + mine, item}, 3)), QStringLiteral("APPROVED"));
        QCOMPARE(verdict(args({"/usr/bin/python3", "-X", "dev", item}, 3)), QStringLiteral("APPROVED"));
        QCOMPARE(verdict(args({"/bin/sh", "-c", ". " + mine + "/x.sh", item}, 3)), QStringLiteral("APPROVED"));
        QCOMPARE(verdict(args({"/usr/bin/python3", "-c", "import os; os.system('" + mine + "/x')", item}, 3)), QStringLiteral("APPROVED"));
        // a plain name of something that is there in the folder it starts in, and a relative path
        const std::string helperPy = w.file("helper.py", "print('x')\n", U, 0644);
        QCOMPARE(verdict(args({"/usr/bin/python3", "helper.py", item}, 2)), QString::fromStdString("S46 " + helperPy));
        QCOMPARE(verdict(args({"/usr/bin/python3", "mine/evil.py", item}, 2)), QString::fromStdString("S46 " + mine + "/evil.py"));
        QCOMPARE(verdict(args({"/usr/bin/python3", "not-there.py", item}, 2)), QStringLiteral("APPROVED")); // only root could create it
        // the item itself is env, its program and that program's options are the item's arguments
        QCOMPARE(verdict(args({"/usr/bin/env", "PYTHONPATH=" + mine, "/usr/bin/python3", "-c", "import mod"}, 0)), QString::fromStdString("S46 " + mine));
        QCOMPARE(verdict(args({"/usr/bin/env", "-C", mine, "/usr/bin/python3", "-c", "import mod"}, 0)), QString::fromStdString("S46 " + mine + "\nfolder"));
        QCOMPARE(verdict(args({"/usr/bin/env", mine + "/tool"}, 0)).left(4), QStringLiteral("S46 "));
        // -S in argv would move the item to another word; the item as one of env's own words
        QCOMPARE(verdict(args({"/usr/bin/env", "-S", "python3 -u", item}, 3)).left(4), QStringLiteral("S01 "));
        QCOMPARE(verdict(args({"/usr/bin/env", "-C", item, "/usr/bin/true"}, 2)).left(4), QStringLiteral("S01 "));
        QCOMPARE(pw.started(), std::size_t(0));

        // an approved start stops starting when such a folder becomes the user's
        const std::string shared = w.dir + "/shared";
        w.fs.addDir(shared, 0, 0, 0755);
        const std::string approved = script("#!/usr/bin/env -S -C " + shared + " python3");
        QVERIFY(find(pw.approve(direct(approved), {}), "APPROVED"));
        QVERIFY(find(pw.run(direct(approved), {}), "STARTED"));
        w.fs.setOwner(shared, U, U);
        const auto msgs = pw.run(direct(approved), {});
        QCOMPARE(checks(msgs), QStringList{"refuse S45"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), approved + "\nprotection");
    }

    void approveChecksTokenNeededOfARealProgram()
    {
#ifndef SLB_ELFDST_PROGRAM
        QSKIP("the test program with a \"$ORIGIN.so\" DT_NEEDED entry was not built");
#else
        // A program built by the real tool chain against a library whose soname is "$ORIGIN.so"
        // (test/cpp/elfdst_lib.c): its DT_NEEDED entry has a token but no '/'. The loader of this
        // system expands it before it looks for a '/' (glibc dl-deps.c expand_dst, then
        // _dl_map_object), so the program loads the file next to its own folder
        // (<folder above>/<its folder>.so), not a library found by name.
        const std::string built = SLB_ELFDST_PROGRAM;
        const int bfd = ::open(built.c_str(), O_RDONLY | O_CLOEXEC);
        QVERIFY(bfd >= 0);
        const auto e = slbsafety::readElfLoadPaths(bfd);
        ::close(bfd);
        QVERIFY(e && !e->damaged);
        QCOMPARE(e->neededPaths, std::vector<std::string>{"$ORIGIN.so"});
        QVERIFY(e->searchFolders.empty());
        QProcessEnvironment env = QProcessEnvironment::systemEnvironment();
        env.remove(QStringLiteral("LD_LIBRARY_PATH"));
        env.remove(QStringLiteral("LD_PRELOAD"));
        {
            QProcess p;
            p.setProcessEnvironment(env);
            p.start(QString::fromStdString(built), {});
            QVERIFY(p.waitForFinished(10000));
            QCOMPARE(p.exitStatus(), QProcess::NormalExit);
            QCOMPARE(p.exitCode(), 42); // the library next to its folder answered
        }
        // moved elsewhere, it looks for exactly <folder above>/<its folder>.so
        QTemporaryDir other;
        const std::string moved = other.path().toStdString() + "/elsewhere/app";
        ::mkdir((other.path().toStdString() + "/elsewhere").c_str(), 0755);
        QVERIFY(QFile::copy(QString::fromStdString(built), QString::fromStdString(moved)));
        {
            QProcess p;
            p.setProcessEnvironment(env);
            p.start(QString::fromStdString(moved), {});
            QVERIFY(p.waitForFinished(10000));
            QVERIFY(p.exitCode() != 42);
            const QByteArray err = p.readAllStandardError();
            QVERIFY2(err.contains(QByteArray::fromStdString(other.path().toStdString() + "/elsewhere.so")), err.constData());
        }
        // the approval checks that file: the user's → refused, root's → approved
        World w;
        Passwordless pw(w);
        const std::string app = w.dir + "/app";
        ::mkdir(app.c_str(), 0755);
        w.fs.addDir(app, 0, 0, 0755);
        QFile in(QString::fromStdString(built));
        QVERIFY(in.open(QIODevice::ReadOnly));
        const std::string prog = w.file("app/app", in.readAll().toStdString());
        const std::string lib = w.file("app.so", "", U, 0644);
        auto msgs = pw.approve(direct(prog), {});
        QCOMPARE(checks(msgs), QStringList{"refuse S46"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), lib);
        w.fs.setOwner(lib, 0, 0);
        QVERIFY(find(pw.approve(direct(prog), {}), "APPROVED"));
        QCOMPARE(pw.started(), std::size_t(0));
#endif
    }

    void approveCountsRelativeLibraryFoldersFromEnvFolder()
    {
        // a relative RUNPATH counts from the folder the program really starts in; with env -C
        // (as argv[0] or on the shebang line) that is env's folder, not the working folder
        // (in the runtime directory: the "#!" lines below name two files and must fit in 255 bytes)
        World w(qEnvironmentVariable("XDG_RUNTIME_DIR") + QStringLiteral("/w-XXXXXX"));
        QVERIFY(w.tmp.isValid());
        QVERIFY2(w.dir.size() < 100, w.dir.c_str());
        Passwordless pw(w);
        const std::string sub = w.dir + "/sub";
        w.fs.addDir(sub, 0, 0, 0755);
        const std::string userLib = sub + "/lib";
        w.fs.addDir(userLib, U, U, 0755); // <working folder>/lib does not exist: only root could make it
        const std::string runner = w.file("runner", elfImage("/bin/sh", {}, {"lib"}, {}));
        const std::string item = w.file("item.txt", "x\n");
        auto args = [](const std::vector<std::string> &argv, int itemIndex) {
            ItemArgs a;
            a.argv = argv;
            a.itemArgIndex = itemIndex;
            return a;
        };
        auto refused = [&pw](const ItemArgs &a) {
            const auto msgs = pw.approve(a, {});
            const Message *c = find(msgs, "CHECK");
            return c ? QString::fromStdString(c->fields[2] + " " + b64decode(c->fields[3]).value_or("")) : QStringLiteral("APPROVED");
        };
        // without -C the working folder counts: approved
        QCOMPARE(refused(args({runner, item}, 1)), QStringLiteral("APPROVED"));
        QCOMPARE(refused(args({"/usr/bin/env", runner, item}, 2)), QStringLiteral("APPROVED"));
        // env's program and its item start in env's -C folder
        const QString expected = QString::fromStdString("S46 " + userLib);
        QCOMPARE(refused(args({"/usr/bin/env", "-C", sub, runner, item}, 4)), expected);
        QCOMPARE(refused(args({"/usr/bin/env", "--chdir=sub", runner, item}, 3)), expected);
        QCOMPARE(refused(args({"/usr/bin/env", "-C", sub, runner}, 3)), expected); // the item is env's program
        // the program named on a shebang line with env -C
        QCOMPARE(refused(direct(w.file("s1", "#!/usr/bin/env -S -C " + sub + " " + runner + "\n"))), expected);
        // several -C folders (GNU env keeps only the last one) are not approvable
        QVERIFY(refused(args({"/usr/bin/env", "-C", "/usr", "-C", sub, runner, item}, 6)) != QStringLiteral("APPROVED"));
        QVERIFY(refused(direct(w.file("s2", "#!/usr/bin/env -S -C /usr -C " + sub + " " + runner + "\n"))) != QStringLiteral("APPROVED"));
        QCOMPARE(pw.started(), std::size_t(0));
    }

    void networkMountIsNeverProtected()
    {
        // what a network or FUSE file system shows as root's can be changed from outside this
        // computer (or by the process that serves it): a warning (S08) for a start with a password,
        // never protected for an approval or a start without one
        // (in the runtime directory: a "#!" line below names a file and must fit in 255 bytes)
        World w(qEnvironmentVariable("XDG_RUNTIME_DIR") + QStringLiteral("/w-XXXXXX"));
        QVERIFY(w.tmp.isValid());
        const std::string share = w.dir + "/share";
        QCOMPARE(::mkdir(share.c_str(), 0755), 0);
        w.fs.addDir(share, 0, 0, 0755);
        w.fs.addMount(share, "cifs");
        const std::string remote = w.file("share/backup.sh", "#!/bin/sh\n");
        const std::string remoteRunner = w.file("share/run", "");
        const std::string item = w.file("tool", "#!/bin/sh\n");
        ItemArgs viaRunner;
        viaRunner.argv = {remoteRunner, item};
        viaRunner.itemArgIndex = 1;
        {
            Harness h;
            h.start(cmdFor({direct(remote)}), w.fs);
            QVERIFY(h.next());
            h.spec(0, kSuffix0, w.dir);
            h.send(line("RUN", {"0"}));
            const auto msgs = h.until("EXIT", "0");
            QCOMPARE(checks(msgs), (QStringList{"warn S08", "warn S14"}));
            QVERIFY(find(msgs, "STARTED"));
        }
        Passwordless pw(w);
        auto refusedFor = [&pw](const ItemArgs &a, const std::string &cwd = {}) {
            const auto msgs = pw.approve(a, {}, "/k", cwd);
            const Message *c = find(msgs, "CHECK");
            return c ? QString::fromStdString(c->fields[2] + " " + b64decode(c->fields[3]).value_or("")) : QStringLiteral("APPROVED");
        };
        QCOMPARE(refusedFor(direct(remote)), QString::fromStdString("S46 " + remote));
        QCOMPARE(refusedFor(viaRunner), QString::fromStdString("S46 " + remoteRunner));
        QCOMPARE(refusedFor(direct(w.file("via.sh", "#!" + remoteRunner + "\n"))), QString::fromStdString("S46 " + remoteRunner));
        // the working folder, and a folder below the mount point
        QCOMPARE(refusedFor(direct(item), share), QString::fromStdString("S46 " + share + "\nfolder"));
        const std::string below = share + "/data";
        w.fs.addDir(below, 0, 0, 0755);
        QCOMPARE(refusedFor(direct(item), below), QString::fromStdString("S46 " + below + "\nfolder"));
        QVERIFY(slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid())).empty());
        // the same files on a local file system are approved, and an approval ends when the
        // folder turns out to be a network mount
        w.fs.addMount(share, "ext4");
        QCOMPARE(refusedFor(direct(remote)), QStringLiteral("APPROVED"));
        QVERIFY(find(pw.run(direct(remote), {}), "STARTED"));
        w.fs.addMount(share, "fuse.sshfs");
        const auto msgs = pw.run(direct(remote), {});
        QCOMPARE(checks(msgs), QStringList{"refuse S45"});
        QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), remote + "\nprotection");
        QCOMPARE(pw.started(), std::size_t(1));
    }

    void runnersThatAreScripts()
    {
        // a runner that is a script itself is started through the interpreter of its own "#!"
        // line, which runs as root too (a tool copied to a root folder from a venv still names the
        // venv's python). Ordinary starts check it like the item's interpreter
        // (in the runtime directory: the "#!" lines below name files and must fit in 255 bytes)
        World w(qEnvironmentVariable("XDG_RUNTIME_DIR") + QStringLiteral("/w-XXXXXX"));
        QVERIFY(w.tmp.isValid());
        const std::string item = w.file("data.txt", "x\n");
        const std::string theirs = w.file("theirs", "", 1001, 0755);
        const std::string tool = w.file("tool", "#!" + theirs + "\n");
        auto args = [](const std::vector<std::string> &argv, int itemIndex) {
            ItemArgs a;
            a.argv = argv;
            a.itemArgIndex = itemIndex;
            return a;
        };
        auto start = [&w](const ItemArgs &a) {
            Harness h;
            h.start(cmdFor({a}), w.fs);
            std::vector<Message> msgs;
            if (h.next()) {
                h.spec(0, kSuffix0, w.dir, a.itemArgIndex);
                h.send(line("RUN", {"0"}));
                msgs = h.until("EXIT", "0");
                h.send(line("BYE", {}));
                h.waitDone();
            }
            return msgs;
        };
        auto msgs = start(args({tool, item}, 1));
        QCOMPARE(checks(msgs), (QStringList{"refuse S04", "warn S14"}));
        const std::string detail = b64decode(find(msgs, "CHECK")->fields[3]).value();
        QVERIFY2(detail.rfind(theirs + "\n" + item + "\nuser:", 0) == 0, detail.c_str());
        QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 refused 0"));
        // the same tool as the interpreter of the item, as env's program there, and one level further
        QCOMPARE(checks(start(direct(w.file("a.sh", "#!" + tool + "\n")))), (QStringList{"refuse S04", "warn S14"}));
        QCOMPARE(checks(start(direct(w.file("b.sh", "#!/usr/bin/env " + tool + "\n")))), (QStringList{"refuse S04", "warn S14"}));
        const std::string outer = w.file("outer", "#!" + tool + "\n");
        QCOMPARE(checks(start(args({outer, item}, 1))), (QStringList{"refuse S04", "warn S14"}));
        // env's program of a runner that is not in root's PATH
        const std::string lost = w.file("lost", "#!/usr/bin/env no-such-program\n");
        QCOMPARE(checks(start(args({lost, item}, 1))), (QStringList{"refuse S17", "warn S14"}));
        // scripts whose interpreters only root can change start as before, and a loop ends
        const std::string fine = w.file("fine", "#!/bin/sh\n");
        msgs = start(args({fine, item}, 1));
        QCOMPARE(checks(msgs), QStringList{"warn S14"});
        QVERIFY(find(msgs, "STARTED"));
        const std::string loopA = w.dir + "/loop-a";
        const std::string loopB = w.file("loop-b", "#!" + loopA + "\n");
        w.file("loop-a", "#!" + loopB + "\n");
        QVERIFY(find(start(args({loopA, item}, 1)), "STARTED"));

        // for an approval such an interpreter must be protected, the user's own included
        Passwordless pw(w);
        const std::string venvPython = w.file("python3", "", U, 0755);
        const std::string mytool = w.file("mytool", "#!" + venvPython + "\n");
        auto refusedFor = [&pw](const ItemArgs &a) {
            const auto m = pw.approve(a, {});
            const Message *c = find(m, "CHECK");
            return c ? QString::fromStdString(c->fields[2] + " " + b64decode(c->fields[3]).value_or("")) : QStringLiteral("APPROVED");
        };
        const QString unprotected = QString::fromStdString("S46 " + venvPython);
        QCOMPARE(refusedFor(args({mytool, item}, 1)), unprotected);
        QCOMPARE(refusedFor(args({"/usr/bin/env", mytool, item}, 2)), unprotected);
        QCOMPARE(refusedFor(direct(w.file("c.sh", "#!" + mytool + "\n"))), unprotected);
        QCOMPARE(refusedFor(direct(w.file("d.sh", "#!/usr/bin/env " + mytool + "\n"))), unprotected);
        const std::string outer2 = w.file("outer2", "#!" + mytool + "\n");
        QCOMPARE(refusedFor(args({outer2, item}, 1)), unprotected);
        // what such a line hands on counts as on the item's own line
        const std::string mine = w.dir + "/mine";
        w.fs.addDir(mine, U, U, 0755);
        const std::string preload = w.file("preload", "#!/usr/bin/env -S PYTHONPATH=" + mine + " /usr/bin/python3\n");
        QCOMPARE(refusedFor(args({preload, item}, 1)), QString::fromStdString("S46 " + mine));
        const std::string unclear = w.file("unclear", "#!/usr/bin/env -S sh -c 'x'\n");
        // the refusal names the runner and what is wrong with it, not the item (which is readable)
        QCOMPARE(refusedFor(args({unclear, item}, 1)), QString::fromStdString("S01 " + unclear + "\nunclear-script"));
        // a chain longer than the kernel follows is not approved
        std::string next = "/bin/sh";
        for (int n = 8; n >= 0; --n) {
            next = w.file("chain-" + std::to_string(n), "#!" + next + "\n");
        }
        const QString tooDeep = refusedFor(args({next, item}, 1));
        QVERIFY2(tooDeep.startsWith(QString::fromStdString("S01 " + w.dir + "/chain-")) && tooDeep.endsWith(QStringLiteral("\ntoo-many-scripts")),
                 qPrintable(tooDeep));
        QVERIFY(!tooDeep.contains(QString::fromStdString(item)));
        // the item's own unclear line is still reported for the item
        QCOMPARE(refusedFor(direct(w.file("own.sh", "#!/usr/bin/env -S sh -c 'x'\n"))),
                 QString::fromStdString("S01 " + w.dir + "/own.sh\ncannot-open"));
        QVERIFY(slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid())).empty());
        // protected all the way: approved, and it starts without a password
        QCOMPARE(refusedFor(args({fine, item}, 1)), QStringLiteral("APPROVED"));
        QVERIFY(find(pw.run(args({fine, item}, 1), {}), "STARTED"));
    }

    void hiddenTextInProgramOrItemRefused()
    {
        // the password dialog and the log show the program and the item file in one line. A
        // name with a line break, an escape or a direction change would show another command
        World w;
        auto start = [&w](const ItemArgs &a, std::size_t *started) {
            Harness h;
            h.start(cmdFor({a}), w.fs);
            std::vector<Message> msgs;
            if (h.next()) {
                h.spec(0, kSuffix0, w.dir, a.itemArgIndex);
                h.send(line("RUN", {"0"}));
                msgs = h.until("EXIT", "0");
                h.send(line("BYE", {}));
                h.waitDone();
                *started += h.runner.requests.size();
            }
            return msgs;
        };
        std::size_t started = 0;
        const std::string plain = w.file("plain", "x\n");
        for (const char *name : {"tool\n--item 0 - 0 1 other", "a\x1b[2Kb", "x\xe2\x80\xaegnp.sh", "y\xe2\x81\xa6z", "left\xe2\x80\x8fright", "tab\there"}) {
            const std::string item = w.file(name, "#!/bin/sh\n");
            auto msgs = start(direct(item), &started);
            QCOMPARE(checks(msgs), (QStringList{"refuse S01", "warn S14"}));
            QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), item + "\nhidden-text");
            QCOMPARE(describe(msgs.back()), QStringLiteral("EXIT 0 refused 0"));
            // as the file a runner opens, and as the runner
            ItemArgs a;
            a.argv = {"/bin/sh", item};
            a.itemArgIndex = 1;
            msgs = start(a, &started);
            QCOMPARE(checks(msgs), (QStringList{"refuse S01", "warn S14"}));
            QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), item + "\nhidden-text");
            a.argv = {item, plain};
            msgs = start(a, &started);
            QCOMPARE(checks(msgs), (QStringList{"refuse S01", "warn S14"}));
            QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), item + "\nhidden-text");
        }
        QCOMPARE(started, std::size_t(0));
        // other arguments may hold line breaks (a script for "sh -c"), and names with a joiner (emoji)
        // or bytes that are not UTF-8 start as before
        ItemArgs script;
        script.argv = {w.file("fam\xf0\x9f\x91\xa8\xe2\x80\x8d\xf0\x9f\x91\xa7.sh", "#!/bin/sh\n"), "line one\nline two", "\xe2\x80\xae"};
        QVERIFY(find(start(script, &started), "STARTED"));
        QCOMPARE(started, std::size_t(1));
        const std::string latin1 = w.file("caf\xe9.sh", "#!/bin/sh\n");
        if (::access(latin1.c_str(), F_OK) == 0) { // some file systems take only UTF-8 names
            QVERIFY(find(start(direct(latin1), &started), "STARTED"));
            QCOMPARE(started, std::size_t(2));
        }
    }

    void approveRecordsOnlyTextShownAsWritten()
    {
        // the real paths an approval records (here the item's, through a link) show as written:
        // no zero-width space, soft hyphen, word joiner, byte order mark or other format character
        World w;
        Passwordless pw(w);
        int n = 0;
        for (const char *hidden : {"\xe2\x80\x8b", "\xc2\xad", "\xe2\x81\xa0", "\xef\xbb\xbf", "\xe2\x80\xae"}) {
            const std::string name = std::string("to") + hidden + "ol";
            const std::string real = w.file(name, "#!/bin/sh\n");
            const std::string link = w.dir + "/tool-" + std::to_string(n++);
            QVERIFY(::symlink(real.c_str(), link.c_str()) == 0);
            w.fs.addSymlink(link, real, 0, 0);
            const auto msgs = pw.approve(direct(link), {});
            QCOMPARE(checks(msgs), QStringList{"refuse S01"});
            QCOMPARE(b64decode(find(msgs, "CHECK")->fields[3]).value(), link + "\nhidden-text");
        }
        QVERIFY(slbsudoers::readApprovals(pw.stateDir(), U, unsigned(::getuid())).empty());
        // a plain name is fine
        QVERIFY(find(pw.approve(direct(w.file("tool", "#!/bin/sh\n")), {}), "APPROVED"));
    }

    void passwordlessTtyTermHasNoPath()
    {
        // a TERM with a path (terminfo outside the system) never reaches a root program
        World w;
        const std::string item = w.file("tool", "#!/bin/sh\n");
        slbhelper::setTtyEnvironment({"TERM=../../tmp/evil", "COLORTERM=truecolor"});
        Harness h;
        h.start(cmdFor({direct(item)}, true), w.fs);
        QVERIFY(h.next());
        h.spec(0, kSuffix0, w.dir);
        h.send(line("RUN", {"0"}));
        QVERIFY(!h.until("EXIT", "0").empty());
        slbhelper::setTtyEnvironment({});
        QCOMPARE(h.runner.requests.size(), std::size_t(1));
        const auto &envp = h.runner.requests[0].envp;
        QVERIFY(std::find(envp.begin(), envp.end(), "COLORTERM=truecolor") != envp.end());
        for (const std::string &e : envp) {
            QVERIFY2(e.rfind("TERM=", 0) != 0, e.c_str());
        }
    }
};

QTEST_GUILESS_MAIN(TestHelperSession)
#include "tst_helper_session.moc"
