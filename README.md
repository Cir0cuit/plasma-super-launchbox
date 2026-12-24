<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<p align="center"><img src="doc/icon.png" alt="Super Launchbox icon" width="128"></p>

<h1 align="center">Super Launchbox</h1>

<p align="center">Start your own scripts and programs from the KDE Plasma desktop, each one exactly the way it needs to run.</p>

<p align="center">
  <img src="https://img.shields.io/badge/KDE_Plasma-6.3%2B-1d99f3?logo=kde&logoColor=white" alt="KDE Plasma 6.3 or newer">
  <img src="https://img.shields.io/badge/Qt-6.7%2B-41cd52?logo=qt&logoColor=white" alt="Qt 6.7 or newer">
  <img src="https://img.shields.io/badge/KDE_Frameworks-6.10%2B-1d99f3?logo=kde&logoColor=white" alt="KDE Frameworks 6.10 or newer">
  <img src="https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fraw.githubusercontent.com%2FCir0cuit%2Fplasma-super-launchbox%2Fmain%2Fpackage%2Fmetadata.json&query=%24.KPlugin.Version&label=version&color=informational" alt="Current version">
  <a href="https://github.com/Cir0cuit/plasma-super-launchbox/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/Cir0cuit/plasma-super-launchbox/build.yml?branch=main&event=push&label=build&logo=github&logoColor=white" alt="Build status"></a>
  <a href="https://store.kde.org/p/2385090"><img src="https://img.shields.io/badge/KDE_Store-Super_Launchbox-1d99f3?logo=kde&logoColor=white" alt="Super Launchbox on the KDE Store"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-GPL--2.0--or--later-blue" alt="Licence GPL-2.0-or-later"></a>
  <img src="https://img.shields.io/badge/platform-Linux-lightgrey?logo=linux&logoColor=white" alt="Platform Linux">
  <img src="https://img.shields.io/badge/C%2B%2B20%20%2F%20QML-00599c?logo=cplusplus&logoColor=white" alt="Written in C++20 and QML">
</p>

Super Launchbox is a widget for the KDE Plasma 6 desktop. You point it at the
folders where you keep scripts, AppImages (portable applications in one
file) and other programs, and it shows them as icons that stay up to date as
files come, go and change. Each item remembers how it should run: in a
terminal window, quietly in the background, without a window, as a background
service that can restart by itself, or as administrator.

Project page: https://cir0cuit.dev/super-launchbox

Also on the [KDE Store](https://store.kde.org/p/2385090). *Get New Widgets…*
installs only the widget from there; its compiled part comes from
`install.sh`, as [Install](#install) describes.

<p align="center"><img src="doc/grid.png" alt="Super Launchbox on the desktop: tabs named All, Scripts and Tools, a search bar, the note “1 running”, and twelve items shown as icons in two rows: scripts, the launchers Firefox ESR and VLC media player, and the AppImages Krita and VEIM. Convert Videos carries a blue play badge because it is running; Mount Network Share and Update System carry an orange lock badge because they run as administrator." width="720"></p>

## What it does

- **Shows your folders as icons.** It lists programs, AppImages, shell,
  Python and other scripts, `.desktop` launchers, Windows programs (`.exe`,
  `.msi`, `.bat`, `.cmd`), Java programs (`.jar`) and Flatpak references and
  bundles. Icons come from the files themselves where possible, and single
  files can be dropped on the widget.
- **Runs each item in one of four ways.** *Automatic*, the default, picks
  the way that suits the kind of file.
  - *In a Terminal Window*, for programs you want to watch or type into.
  - *In the Background*, with what the program prints saved in a log file.
  - *Without a Window (Headless)*, where the program finds no screen to open
    windows on, or only an invisible virtual one if it will not start
    without a screen.
  - *As a Background Service*, which can restart by itself.
- **Runs it differently just once.** *Run With* in the context menu starts
  an item in another way or with extra arguments, without changing its saved
  settings.
- **Remembers settings for each item.** Arguments, environment variables,
  the working folder, the interpreter of a script, Wine or Proton for a
  Windows program, limits for processor and memory, a question before the
  start, and a notification at the end. A preset shares one set of settings
  among several items.
- **Shows what is running.** A badge marks a running item, *Show Output*
  follows what it prints when it runs outside a terminal window, *Stop* ends
  it, and every item keeps a history of its runs.
- **Runs several items together.** Select items and run them all at once or
  one after another, and save such a batch as a chain: one item that runs
  them again.
- **Starts items from anywhere.** From KRunner (Plasma's search bar) and the
  search of the application launcher, with a global keyboard shortcut, or by
  itself when you log in.
- **Runs programs as administrator**, after you approved them. The section
  [Running programs as administrator](#running-programs-as-administrator)
  explains how.
- **Fits the desktop or a panel.** Icons, a list or compact tiles; tabs for
  folders, file kinds and your own groups; a search bar. In a panel the
  widget is an icon that opens the items in a popup.

<p align="center"><img src="doc/run-with.png" alt="The context menu of the item Convert Videos with the entries Run, Run With, Run as Administrator, Show Output, History, Details, Edit, Pin, Hide, Add to Group, Open Containing Folder and Copy Path. The Run With submenu lists In a Terminal Window, Keep It Open; In the Background; Without a Window (Headless); On an Invisible Virtual Screen; As a Background Service; and With Arguments." width="720"></p>

## How it works

### Programs run under systemd, apart from Plasma

Super Launchbox does not start your programs as a part of Plasma. It asks
systemd, the service manager of your login session, to start every run as a
unit of its own; a unit is what systemd calls each thing it starts and
manages. A program therefore keeps running when Plasma restarts, and the
widget finds it again afterwards. systemd also keeps a program together with
everything it starts, so *Stop* ends all of it.

### Settings come in layers

A setting of an item is taken from the last of these places that sets it:

1. The default for the kind of file, which the *File Types* page of the
   widget's settings can change per file extension.
2. The *Run Defaults* page of the widget's settings.
3. A preset, when the item uses one.
4. The folder's `.launchbox.json` file, if you turn it on for that folder;
   it is off by default. It holds settings for the items of the folder, so
   they travel with the folder when you copy it.
5. The item's own settings, made with *Edit…* in its context menu.

*Run With* overrides all of them for a single run. Under every run setting
that the item does not set itself, the item editor says where the value
comes from, and it shows at the bottom the command that will run.

<p align="center"><img src="doc/editor.png" alt="The item editor for Update System, a shell script, open on the page How It Runs; the pages General, How It Runs, Arguments and Environment, Program, Administrator, Behaviour, and Shortcut and Login are listed on the left. Run is set to Automatic (In a terminal window), Output to Automatic (Not saved), Terminal to Plasma's default terminal (Konsole), When it ends to Keep it open if the program fails, and In the open window to Wait for Enter; each says “Built-in default” underneath. The command that will run is shown at the bottom." width="720"></p>

## Running programs as administrator

Some programs need administrator rights, for example a script that updates
the system or mounts a drive. Scripts, programs, AppImages, Java programs
and `.desktop` launchers can run as administrator: always, or just once with
*Run as Administrator* in the context menu.

The widget never starts a program as administrator itself. The password is
asked by one of the system's own tools for this: pkexec (the default, a
system dialog), sudo, kdesu or run0. What that tool starts is a small helper
program that belongs to root. The helper checks the program once more and
starts it.

Before the first such start, Super Launchbox shows the file and asks you to
approve it. It remembers exactly this file and its command, and asks again
when either changes.

<p align="center"><img src="doc/admin.png" alt="The dialog “Run Update System as administrator?”: it says that a program that runs as administrator can change anything on this computer, shows the file with its owner (the administrator), its size and its modification date, says that pkexec asks for an administrator password in a system dialog and that running Update System as administrator has not been approved yet, and offers the buttons Approve and Run and Cancel." width="620"></p>

For a program that you can change yourself, such as a script in your home
folder, the dialog also offers *Make a Protected Copy…*, so that no other
program can alter it before it runs as administrator.
[Running programs as administrator](doc/administrator.md) describes the
approval, protected copies, every check and what the checks cannot cover, and
[Starting administrator programs without a password](doc/passwordless-sudo.md)
the optional set-up through sudo.

## Requirements

- KDE Plasma 6.3 or newer, with KDE Frameworks 6.10 and Qt 6.7 or newer.
- systemd 254 or newer, including its service manager for your login
  session (`systemctl --user`): every program is started through it.
- polkit, the system service that asks for the administrator password, with
  its command pkexec: for running programs as administrator with the default
  method.

Super Launchbox has been built and tested on Fedora 44 and 45, Debian 13,
Ubuntu 26.04 and 26.10, and Arch Linux. Ubuntu 24.04 does not ship KDE
Frameworks 6 and cannot run it.

Some kinds of file need a program of their own: Windows programs need Wine,
Proton or umu-launcher (tools that run Windows programs on Linux), `.jar`
files a Java runtime, and Flatpak references and bundles `flatpak`. [Extra
programs for some features](doc/guide.md#extra-programs-for-some-features)
in the guide lists these and the small tools that single features use.

## Install

Super Launchbox consists of the widget, compiled modules that the widget
loads, and helper programs. The widget and the modules are installed in your
home folder. The helper programs are installed as root, because the one that
starts programs as administrator must belong to root. The steps below install
everything; [Installed files and uninstalling](doc/installed-files.md) lists
what goes where.

### 1. Install the build tools and libraries

Run the command for your distribution.

**Fedora**

```bash
sudo dnf install git cmake make gcc-c++ pkgconf-pkg-config gettext \
    qt6-qtbase-devel qt6-qtdeclarative-devel kf6-kcoreaddons-devel \
    kf6-kconfig-devel kf6-ki18n-devel kf6-kservice-devel kf6-kio-devel \
    kf6-knotifications-devel kf6-kglobalaccel-devel zlib-devel xz-devel \
    libzstd-devel kf6-kpackage kf6-kdeclarative kf6-kitemmodels \
    kf6-kcmutils kf6-kiconthemes
```

**Debian / Ubuntu**

```bash
sudo apt install git cmake make g++ pkg-config gettext \
    qt6-base-dev qt6-declarative-dev libkf6coreaddons-dev libkf6config-dev \
    libkf6i18n-dev libkf6service-dev libkf6kio-dev libkf6notifications-dev \
    libkf6globalaccel-dev zlib1g-dev liblzma-dev libzstd-dev \
    kpackagetool6 libkf6config-bin \
    qml6-module-org-kde-draganddrop qml6-module-org-kde-kquickcontrols \
    qml6-module-org-kde-kitemmodels qml6-module-org-kde-kcmutils \
    qml6-module-org-kde-iconthemes
```

**Arch Linux**

```bash
sudo pacman -S --needed git cmake make gcc pkgconf gettext \
    qt6-base qt6-declarative kcoreaddons kconfig ki18n kservice kio \
    knotifications kglobalaccel zlib xz zstd kpackage kdeclarative \
    kitemmodels kcmutils kiconthemes
```

### 2. Build and install

```bash
git clone https://github.com/Cir0cuit/plasma-super-launchbox.git
cd plasma-super-launchbox
./install.sh
```

Run `install.sh` as your normal user, not as root. It builds everything,
asks once for a password to install the helper programs (sudo asks for yours;
on a system without sudo, su asks for the root password), and installs the
widget for you. Every user of the computer who wants the widget runs it;
users who are not administrators can do so once an administrator has installed
the same version.

### 3. Restart Plasma

Plasma loads the new version after a restart of the desktop shell:

```bash
systemctl --user restart plasma-plasmashell.service
```

### 4. Add the widget and your first folder

Right-click the desktop, choose *Add or Manage Widgets…* and drag *Super
Launchbox* (category *Application Launchers*) onto the desktop or into a
panel. The empty widget shows the button *Add Folder…*, which opens its
settings. On the *Folders* page, press *Add Folder…*, pick a folder with your
scripts or programs and confirm the dialog that follows with *OK*. Then press
*OK* in the settings: everything in the folder that can run appears in the
widget. Later, a right click on an empty spot of the widget and *Configure…*
opens the settings again.

### Updating

In the source folder:

```bash
git pull
./install.sh
systemctl --user restart plasma-plasmashell.service
```

If you no longer have the source folder, follow steps 2 and 3 above again.

### After a system upgrade

The compiled modules have to match the Qt and KDE libraries of the system.
Super Launchbox takes care of that: at login it checks whether an upgrade has
changed them, and compiles the modules again in the background if so. This
takes a few minutes, uses the packages of step 1 and asks for no password. The
widget usually keeps working meanwhile; if the old modules cannot be loaded any
more, it shows "Rebuilding for this system…" until the new ones are ready.
Keep the packages of step 1 installed. The source folder is not needed for
this.

Version 1.0.0 does not do this yet. Update it once as described under
[Updating](#updating); this removes the modules that version 1.0.0 installed
for the whole computer, so every user of the widget has to run `./install.sh`.

If the panels and the wallpaper are gone after an upgrade, see
[The desktop does not start](doc/troubleshooting.md#the-desktop-does-not-start).

### Installing from the KDE Store

*Get New Widgets…* in Plasma installs only the widget, not the compiled
modules and the helper programs. The widget then shows "Super Launchbox needs
its system components", with a button that opens these steps, until you have
followed steps 1 to 3 above.

## Uninstall

Remove the widgets from the desktop and the panels, then run
`./uninstall.sh` in the source folder and restart Plasma as in step 3.
[Installed files and uninstalling](doc/installed-files.md) says what
removing a widget deletes, and what the script removes, asks and keeps.

## More documentation

- [Using Super Launchbox](doc/guide.md): folders and file kinds, launchers,
  the settings of an item, output and history, chains, KRunner, shortcuts,
  start at login, and the extra programs some features need.
- [Running programs as administrator](doc/administrator.md): approvals,
  protected copies, the checks before a start, stopping, and what the
  protection does not cover.
- [Starting administrator programs without a
  password](doc/passwordless-sudo.md): the two kinds of passwordless sudo,
  their rules, and sudo rules made outside Super Launchbox.
- [Installed files and uninstalling](doc/installed-files.md): what is
  installed where, why root is needed, and the options of `uninstall.sh`.
- [Troubleshooting](doc/troubleshooting.md): messages and problems of the
  installation and of a start, what to do about them, and how to report a
  problem.

Report problems in the issues on GitHub:
https://github.com/Cir0cuit/plasma-super-launchbox/issues.

## How this was built

Super Launchbox was written with an AI coding agent, Claude Code, doing the
implementation, under human direction and review. Here is what was checked
and what was not, so that you can judge it for yourself.

- **Automated tests.** The source comes with tests of the C++ parts, with
  stand-ins for systemd, polkit, sudo and the terminal programs; of the
  interface; of `install.sh`, `uninstall.sh` and the script that rebuilds the
  modules; and of the readers for AppImages, Windows programs and archives,
  which are also fed damaged files. All of them pass.
- **Installation.** The steps under [Install](#install), a second run of
  `install.sh` and `uninstall.sh` were run on freshly set up systems with
  Fedora 44, Debian 13, Ubuntu 26.04 and 26.10, and Arch Linux.
  The rebuild after a system upgrade was tried on Fedora 45 with a real
  upgrade and downgrade of Qt and the KDE libraries.
- **On real desktops.** The widget has been installed and run on desktops
  with Fedora 45 (Plasma 6.8) and Debian (Plasma 6.7), both on Wayland, and
  with Arch Linux.

In the tests, every other program the widget works with is a stand-in: Wine,
umu-launcher, Java, Flatpak, the terminal programs, pkexec, sudo, kdesu and
run0. How well it works with the real ones is known only from use on the
desktops above. An X11 session has not been tried. If something misbehaves,
the most useful report says what your system is and what you did;
[Reporting a problem](doc/troubleshooting.md#reporting-a-problem) lists what
to include.

## Licence

Super Launchbox is free software under the GNU General Public License,
version 2 or (at your option) any later version (GPL-2.0-or-later). The full
text is in [LICENSE](LICENSE).
