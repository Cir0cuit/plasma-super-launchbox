<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
# Troubleshooting

Super Launchbox is a widget for the KDE Plasma 6 desktop that shows the
scripts and programs in your folders as icons and runs each one in the way
you choose. This page explains the messages and problems that need more
than the message itself says, first those of the installation, then those of
a start, and ends with how to report a problem. A heading in quotation marks
is the message as the widget shows it.

Two commands come up several times. `./install.sh` is run in the folder
with the source of Super Launchbox, and Plasma is restarted with:

```bash
systemctl --user restart plasma-plasmashell.service
```

## The desktop does not start

If the panels and the wallpaper are missing, open a terminal with
Ctrl+Alt+T, or a text console with Ctrl+Alt+F3 where you log in with your
name and password. Take the modules of Super Launchbox out of use and start
Plasma again:

```bash
systemctl --user stop superlaunchbox-rebuild.service
rm ~/.local/share/superlaunchbox/modules/status.ini
systemctl --user reset-failed plasma-plasmashell.service
systemctl --user restart plasma-plasmashell.service
```

From the text console, Ctrl+Alt+F1 or Ctrl+Alt+F2 leads back to the desktop.
The modules are then compiled again, and the widget loads them when they are
ready. If the desktop still does not start, Super Launchbox is not the cause.

Version 1.0.0 has neither this service nor this file. Update it instead, in
the folder with the source:

```bash
git pull
./install.sh
systemctl --user reset-failed plasma-plasmashell.service
systemctl --user restart plasma-plasmashell.service
```

If the desktop starts and disappears again some minutes later, the newly
compiled modules have the same fault. Turn the rebuilding off with the
following command, take the modules out of use once more as described first,
and [report the problem](#reporting-a-problem):

```bash
systemctl --user disable --now superlaunchbox-rebuild.service
```

## "Super Launchbox needs its system components"

The widget is installed, but its compiled modules are not, or they cannot be
loaded, or a package the widget needs is missing. This happens when only the
widget was installed, without `install.sh`. Follow the
[installation steps in the README on GitHub](../README.md#install): install
the build tools and libraries and run `./install.sh`.

If you did run `install.sh`, look at the service that compiles the modules
again after a system upgrade:

```bash
systemctl --user status superlaunchbox-rebuild.service
```

## "Rebuilding for this system…"

Qt or the KDE libraries have changed since the modules were compiled, usually
through a system upgrade, and the old modules cannot be loaded any more. They
are being compiled again, which can take a few minutes. The items then appear
by themselves.

## "Super Launchbox needs packages to rebuild itself"

The modules have to be compiled again after a system upgrade, and a package
for that is missing. The widget shows the command that installs everything
needed. Run it, then log out and in again.

## "Super Launchbox could not rebuild itself"

Compiling the modules again failed. The last lines of
`~/.local/share/superlaunchbox/modules/rebuild.log` say why. Often a newer
version of Super Launchbox already works with the upgraded libraries: run
`git pull` and `./install.sh` in the folder with the source. After three
failed attempts it is tried again only when the libraries change.

To start a rebuild yourself:

```bash
bash ~/.local/share/superlaunchbox/modules/source/src/scripts/slb-rebuild \
    --root ~/.local/share/superlaunchbox/modules --force
```

## `install.sh` fails although every package is installed

If the source folder was copied from another Linux installation, its `build`
folder still names that system's tools and libraries. `install.sh` moves such
a folder to `build-old-…` and builds from scratch when it can tell: from the
distribution recorded in the folder, from the source folder it was made for,
or, in a folder without that record, from a tool or library that does not
exist here. It cannot tell two installations of the same distribution apart.
If configuring or building still fails, remove `build` yourself and run
`./install.sh` again.

A `build-old-…` folder can be deleted, unless you still need its list of
installed files: `install_manifest.txt` in it lists what was installed from
it, and `uninstall.sh` reads only the list in `build`.

## "Super Launchbox components do not match"

The compiled modules and the widget come from different versions, for example
after an update of the widget from the KDE Store. Run `git pull` and
`./install.sh` in the folder with the source, and restart Plasma.

## "Programs cannot be started"

Three messages begin with these words. Every program is started through
systemd's service manager for your login session, version 254 or newer.

- "… does not respond", in the widget, and "… it does not answer", on the
  *Run Defaults* page of the settings: the service manager cannot be
  reached. Run `systemctl --user status` in a terminal. If it reports an
  error as well, the service manager is not running. Logging out and in
  again starts it on a system that uses systemd, and the widget notices by
  itself when it is back; without systemd, Super Launchbox cannot start
  programs.
- "… needs systemd version 254 or later …", when an item is started: systemd
  is too old, or its service manager for your session was not running when
  the widget looked for it. `systemctl --version` shows the version in its
  first line. Below 254, Super Launchbox needs a newer release of your
  distribution; with 254 or later, go on as in the entry above.

## Running as administrator does not work

The *Security* page of the settings shows the state under *Running as
administrator*. When *Status* does not say *Ready.*, the helper programs are
incomplete: run `./install.sh` again and restart Plasma. Below it, the page
lists the ways to ask for the password that this computer has. If
`install.sh` warned that `slb-root-helper`, the program that starts others
as administrator, "is reached through a symlink" (a symbolic link), delete
the `build` folder in the source folder, run `./install.sh` again and
restart Plasma.

## "sudo still asks for a password for Super Launchbox"

The item is set to *sudo without a password*, but sudo would ask for one, so
the program was not started. When sudo refuses only at the start itself, the
message begins with "sudo did not allow Super Launchbox to start this
without a password" and means the same. Set up passwordless sudo again on
the *Security* page under *Passwordless sudo*, or choose another way to ask
for the password for this item. *Check Again* on that page shows what sudo
allows right now. The page
[Starting administrator programs without a password](passwordless-sudo.md)
describes the set-up.

## Global shortcuts do not work

The *Shortcuts and KRunner* page of the settings shows the cause.

- *Use the shortcuts of the items* is off.
- The state next to a shortcut says "Used by …": another program has the
  key. Press *Change…* and choose a different one.
- The item editor says that the shortcuts part cannot be loaded. Run
  `./install.sh` again and restart Plasma.
- The page says "Global shortcuts are not available: Super Launchbox was
  installed without its optional shortcuts part." The KGlobalAccel
  development package was missing during the build, and `install.sh` said
  so. Install `kf6-kglobalaccel-devel` on Fedora, `libkf6globalaccel-dev` on
  Debian / Ubuntu or `kglobalaccel` on Arch Linux, run `./install.sh` again
  and restart Plasma.

## No results in KRunner

On the *Shortcuts and KRunner* page, the line under *Offer the items in
KRunner and in the launcher search* says *Active.* when the widget is ready
to answer KRunner, and *Not active.* otherwise;
[KRunner, shortcuts and start at login](guide.md#krunner-shortcuts-and-start-at-login)
in the guide says what that takes. If it is active and nothing shows up,
check that Super Launchbox is not switched off in KRunner's own list of
plugins.

## A program fails at once

- In a terminal window, read the message there. The window stays open when
  the program fails, unless you changed *When it ends*.
- In the other ways to run, *Show Output* in the context menu shows what the
  program printed.
- *Details…* in the context menu lists what the item is missing, such as an
  interpreter, a runner or a tool.

## Reporting a problem

On the *Shortcuts and KRunner* page, turn on *Show Advanced Settings* and
press *Copy Diagnostics* under *Maintenance*. It copies the version, the
state of the installed parts and a few facts about the widget, such as the
size of its logs, but no file names or paths. Add it to an issue on GitHub:
https://github.com/Cir0cuit/plasma-super-launchbox/issues. Error messages of
the widget itself are in Plasma's log:

```bash
journalctl --user -u plasma-plasmashell.service
```
