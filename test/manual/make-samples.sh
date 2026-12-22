#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
#
# make-samples.sh [--edge-cases] DIR
#
# Creates the sample tree for manual tests in DIR, which must not exist or be empty. Add DIR to a
# widget as a folder with depth 2 to see every sample. Nothing is downloaded and nothing outside DIR
# is changed; AppImage, .exe and .jar samples are the tester's own.
#
#   basic/ok.sh              exits 0
#   basic/fail-3.sh          exits 3
#   basic/loop-60s.sh        prints a line every second, 60 s
#   basic/ignore-term.sh     ignores SIGTERM
#   basic/output-50mb.sh     prints 50 MB
#   basic/read-stdin.sh      reads a line from stdin
#   basic/print-args.sh      prints its arguments, one per line
#   basic/print-env.sh       prints its user and environment
#   basic/crlf.sh            CRLF line endings
#   basic/not-executable.sh  mode 0644                       "Make executable"
#   basic/true-copy          a copy of the true program (ELF)
#   basic/link-to-ok.sh      symlink to ok.sh
#   python/hello.py          prints the Python prefix; .launchbox.json points it at python/venv
#   python/venv/             a virtual environment (only when python3 is installed)
#   desktop/trusted.desktop, untrusted.desktop, link.desktop (Type=Link),
#   desktop/substitute-uid.desktop (X-KDE-SubstituteUID=true)
#   shared/                  mode 0777, holds shared/in-shared.sh
#   .launchbox.json          sidecar: names, fixed arguments, a working directory, the venv and a
#                            rootSuggested hint
#
# --edge-cases also creates edge/: a file name with a newline, a name that is not
# valid UTF-8, a FIFO named pipe.sh and a symlink loop.

set -eu

usage() {
    echo "usage: $0 [--edge-cases] DIR" >&2
    exit 1
}

edge=0
dir=""
for arg in "$@"; do
    case "$arg" in
        --edge-cases) edge=1 ;;
        -h|--help) sed -n '4,/^$/p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*) usage ;;
        *) [ -z "$dir" ] || usage; dir=$arg ;;
    esac
done
[ -n "$dir" ] || usage

if [ -e "$dir" ] && [ -n "$(ls -A "$dir" 2>/dev/null)" ]; then
    echo "error: $dir exists and is not empty" >&2
    exit 1
fi
mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
umask 022

# script NAME MODE: writes stdin to NAME with MODE.
script() {
    cat > "$dir/$1"
    chmod "$2" "$dir/$1"
}

mkdir -p "$dir/basic" "$dir/python" "$dir/desktop" "$dir/shared"

script basic/ok.sh 0755 <<'EOF'
#!/bin/sh
echo "ok.sh: hello from $(id -un) in $(pwd)"
exit 0
EOF

script basic/fail-3.sh 0755 <<'EOF'
#!/bin/sh
echo "fail-3.sh: failing on purpose" >&2
exit 3
EOF

script basic/loop-60s.sh 0755 <<'EOF'
#!/bin/sh
i=1
while [ "$i" -le 60 ]; do
    echo "loop-60s.sh: line $i of 60"
    i=$((i + 1))
    sleep 1
done
EOF

script basic/ignore-term.sh 0755 <<'EOF'
#!/bin/sh
trap 'echo "ignore-term.sh: SIGTERM received and ignored"' TERM
echo "ignore-term.sh: running as pid $$; only SIGKILL ends me"
while :; do
    sleep 1
done
EOF

script basic/output-50mb.sh 0755 <<'EOF'
#!/bin/sh
# 50 MiB of text in lines of 64 bytes.
yes 'output-50mb.sh: a line of filler text to make the log grow fast..' | head -c 52428800
echo
echo "output-50mb.sh: done"
EOF

script basic/read-stdin.sh 0755 <<'EOF'
#!/bin/sh
printf 'read-stdin.sh: type a line and press Enter: '
if read -r line; then
    echo "read-stdin.sh: got [$line]"
else
    echo "read-stdin.sh: stdin is closed (no terminal)"
fi
EOF

script basic/print-args.sh 0755 <<'EOF'
#!/bin/sh
echo "print-args.sh: $# argument(s)"
for a in "$@"; do
    printf '[%s]\n' "$a"
done
EOF

script basic/print-env.sh 0755 <<'EOF'
#!/bin/sh
echo "print-env.sh: running as $(id)"
echo "print-env.sh: working directory $(pwd)"
env | LC_ALL=C sort
EOF

printf '#!/bin/sh\r\necho "crlf.sh: this file has CRLF line endings"\r\n' > "$dir/basic/crlf.sh"
chmod 0755 "$dir/basic/crlf.sh"

script basic/not-executable.sh 0644 <<'EOF'
#!/bin/sh
echo "not-executable.sh: started through its interpreter"
EOF

# The program, not the shell builtin that command -v would name.
true_bin=""
for t in /usr/bin/true /bin/true; do
    if [ -x "$t" ]; then
        true_bin=$t
        break
    fi
done
if [ -n "$true_bin" ]; then
    cp "$true_bin" "$dir/basic/true-copy"
    chmod 0755 "$dir/basic/true-copy"
else
    echo "note: no true program found - basic/true-copy skipped"
fi

ln -s ok.sh "$dir/basic/link-to-ok.sh"

script python/hello.py 0755 <<'EOF'
#!/usr/bin/env python3
import sys
print("hello.py: Python", sys.version.split()[0], "prefix", sys.prefix)
print("hello.py: in a virtual environment" if sys.prefix != sys.base_prefix else "hello.py: no virtual environment")
EOF
if command -v python3 >/dev/null 2>&1; then
    python3 -m venv --without-pip "$dir/python/venv"
else
    echo "note: python3 not found - python/venv skipped"
fi

script desktop/trusted.desktop 0755 <<EOF
[Desktop Entry]
Type=Application
Name=Sample (trusted launcher)
Exec=$dir/basic/ok.sh
Icon=utilities-terminal
Terminal=false
EOF

script desktop/untrusted.desktop 0644 <<EOF
[Desktop Entry]
Type=Application
Name=Sample (untrusted launcher)
Exec=$dir/basic/ok.sh
Icon=dialog-warning
Terminal=false
EOF

script desktop/link.desktop 0644 <<EOF
[Desktop Entry]
Type=Link
Name=Sample (link to the sample folder)
URL=file://$dir
Icon=folder
EOF

script desktop/substitute-uid.desktop 0755 <<EOF
[Desktop Entry]
Type=Application
Name=Sample (asks for another user)
Exec=$dir/basic/print-env.sh
Icon=system-run
Terminal=false
X-KDE-SubstituteUID=true
X-KDE-Username=root
EOF

script shared/in-shared.sh 0755 <<'EOF'
#!/bin/sh
echo "in-shared.sh: I live in a folder anyone can write to"
EOF
chmod 0777 "$dir/shared"

cat > "$dir/.launchbox.json" <<'EOF'
{"format":"superlaunchbox-sidecar","version":1,"generator":"make-samples.sh",
 "items":{
   "basic/ok.sh":{"name":"Sample: says hello","pinned":true},
   "basic/print-args.sh":{"name":"Sample: print arguments",
                          "settings":{"runMode":"terminal","terminalHold":"keep",
                                      "args":["two words","quote's \"inside\"","$HOME"],"promptArgs":true}},
   "basic/print-env.sh":{"rootSuggested":true,
                         "settings":{"runMode":"terminal","terminalHold":"keep","env":{"SAMPLE_VAR":"from the sidecar"}}},
   "basic/loop-60s.sh":{"settings":{"runMode":"detached","workingDir":"./basic"}},
   "python/hello.py":{"settings":{"pythonVenv":"./python/venv","runMode":"terminal","terminalHold":"keep"}}}}
EOF

if [ "$edge" -eq 1 ]; then
    mkdir -p "$dir/edge"
    script "edge/$(printf 'a\nb.sh')" 0755 <<'EOF'
#!/bin/sh
echo "a newline in my name"
EOF
    script "edge/$(printf 'caf\351.sh')" 0755 <<'EOF'
#!/bin/sh
echo "my name is Latin-1, not UTF-8"
EOF
    mkfifo "$dir/edge/pipe.sh"
    ln -s loop "$dir/edge/loop"
fi

echo "Samples written to $dir"
echo "Add it to a widget as a folder with depth 2. AppImage, .exe and .jar samples are your own."
