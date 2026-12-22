<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
# Using Super Launchbox

Super Launchbox is a widget for the KDE Plasma 6 desktop that shows the
scripts and programs in your folders as icons and runs each one in the way
you choose. This page describes its features one by one: folders and file
kinds, launchers, the ways to run a program, the settings of an item, output
and history, batches and chains, KRunner, shortcuts and start at login, the
layout, and the extra programs that some features need. Installing it is
covered by the [README on GitHub](../README.md#install).

## Folders and files

Folders are added on the *Folders* page of the widget's settings (right-click
an empty spot in the widget and choose *Configure…*).

<p align="center"><img src="settings.png" alt="The Super Launchbox settings window on the Folders page, with the pages Folders, File Types, Run Defaults, Presets, Appearance, Security, Shortcuts and KRunner, Keyboard Shortcuts, and About on the left. Under the Add Folder button, the folders Scripts and Tools are listed with their paths below /opt/launchbox-demo, depth 0, all enabled kinds and folder settings off, each with controls to switch it off, edit it, move it and remove it. Below are the Added files section with an Add Files button, and the choice of what happens when files are dropped on the widget, set to Ask." width="720"></p>

- A widget takes up to 64 folders. *Edit…* (the pencil) next to a folder
  sets its *Label*, the *Subfolder depth* (0 to 8; 0 lists only the files
  directly in the folder), *Include patterns* and *Exclude patterns* (a
  pattern without `/` matches the file name, one with `/` the path inside
  the folder), *Show hidden files*, *Follow symbolic links* (when it is off,
  linked files and folders are not listed) and, with *Use its own file
  kinds*, which kinds of file this folder lists.
- The widget notices files that are added, removed, renamed or changed, and
  shows the result within a few seconds. A folder with more than 256
  subfolders to watch, or 1024 in all folders together, is checked once a
  minute instead, and the widget says so. *Rescan Folders* in the menu of an
  empty spot reads everything again.
- A folder lists at most 5000 items and looks through at most 50,000 files,
  and a widget shows at most 20,000 items. When a limit is reached, the
  widget says so.
- Single files outside these folders are added with *Add Files…* or by
  dropping them on the widget. A dropped file is added where it is, or copied
  or moved into one of your folders; *When files are dropped* on the
  *Folders* page decides which, or lets the widget ask each time.

### Recognised kinds of file

The *File Types* page lists the kinds under *List these files* and lets you
switch each one off:

- **Program**: compiled programs.
- **AppImage**: portable applications in one file.
- **Shell script** and **Script**: scripts for sh, bash, zsh, fish and other
  shells, and Python, Perl, Ruby, JavaScript and other scripts. A script is
  recognised by its first line (`#!`) or by its file extension.
- **Launcher**: `.desktop` files.
- **Windows program**: `.exe`, `.msi`, `.bat` and `.cmd` files, run with
  Wine, Proton or umu-launcher (tools that run Windows programs on Linux).
- **Java program**: `.jar` files.
- **Flatpak**: Flatpak references and bundles.

The table *File extensions* on the same page says for each extension which
program runs it and how it starts. *Add Extension…* adds an extension of
your own with its interpreter. *Edit…* (the pencil) in a row opens its
settings, where *Run with* chooses, for example, between Wine, Proton and
umu-launcher for `.exe` files.

A script that is not marked as executable is still listed and is started
through its interpreter (the option *Also list matching files that are not
executable* is on by default). *Make Executable* in its context menu changes
the file. An AppImage that is not marked as executable is listed too, but
does not start until it is; the message that appears then offers *Make
Executable and Run*.

Icons come from the file itself where possible: the icon inside an AppImage
or a Windows program, the icon a launcher names, the icon of an installed
Flatpak app. *Edit…* in the context menu gives any item another name or
icon, and *Pin* and *Hide* in the same menu keep it at the front or out of
sight. To bring a hidden item back, turn on *Show hidden items* on the
*Appearance* page of the settings and choose *Show* in its context menu.

When `gpg` is installed, Super Launchbox checks the signature inside a
signed AppImage: whether the contents match it, and whether the signing key
is the same as last time. The key comes from the file itself, so the check
does not show who made the file. *Details…* in the context menu shows the
result, and *Checks* on the *Security* page of the settings turns the check
off.

### Launchers

A `.desktop` launcher is listed under the name and with the icon it
declares, and is started through its own command. Launchers that declare
themselves hidden, and application launchers without a command, are not
listed.

- **Trust.** A launcher counts as trusted when it is in an applications
  folder (the system's, or `~/.local/share/applications`) or in an autostart
  folder such as `~/.config/autostart`, when it belongs to the
  administrator, or when the file is marked as executable. A launcher that
  is not trusted asks before every run and cannot start at login. *Trust
  This Launcher* in its context menu marks the file as executable.
- **Working folder.** A launcher starts in the folder it names itself, or in
  your home folder when it names none, unless you set a working folder for
  the item.
- **Arguments.** A launcher accepts only files and addresses as arguments,
  and some accept just one, or none; when they do not all fit, it starts
  without any of them. An argument that begins with `-`, such as `--verbose`,
  is left out and the others are passed, so in `--profile work` the word
  `work` is taken for the name of a file. Give a file whose own name begins
  with `-` as `./-name` or by its full path. Wherever the command is shown,
  such as in the item editor and under *Details…*, a note says when arguments
  are left out.
- **Actions.** When a launcher offers actions, *Run With* lists them under
  *Actions*, together with *Main Entry* for its normal command. *Default
  action* on the *General* page of the item editor chooses what every
  ordinary start runs.
- **Links.** A launcher that only holds a link is opened with the default
  application for that link; run settings do not apply to it.

### Settings that travel with a folder

A folder can keep the names, icons and run settings of its items in a file
named `.launchbox.json`, so they come along when the folder is copied to
another computer. This is off for every new folder. Turn it on with *Folder
settings file* in the folder's settings:

- *Off*: a `.launchbox.json` file in the folder is ignored.
- *Read*: its settings are used; changes you make stay in this widget.
- *Read and write*: changes are also saved in the file.

*Import Now…* and *Export Now* in the same place copy the settings once in
either direction. For a single item, *Ignore the folder settings for this
item* on the *General* page of its editor switches the file off.

Such a file can change what an item runs: its command, interpreter,
arguments and environment variables. Turn it on only for folders whose
content you trust. It never makes a program run as administrator, and it
carries no shortcuts and no start at login. A file that belongs to another
user (other than the administrator), or that other users can change, is not
used; the *Folders* page then says so.

## Ways to run a program

Every item runs in one of four ways, chosen with *Run* on the *How It Runs*
page of the item editor, or for all items on the *Run Defaults* page.
*Automatic* picks by the kind of file: scripts, `.bat` and `.cmd` files and
programs without windows run in a terminal window; programs with windows,
AppImages, `.jar` and `.msi` files and Flatpaks run in the background; a
launcher runs the way it asks for itself.

- **In a terminal window.** *Terminal* chooses Plasma's default terminal,
  one of the installed terminals that Super Launchbox knows (Konsole, XTerm,
  kitty, Alacritty, foot, WezTerm, GNOME Terminal, GNOME Console, Ptyxis and
  xdg-terminal-exec) or a command of your own. *When it ends* closes the
  window, keeps it open, or keeps it open only if the program fails, which
  is the default. What the program prints is shown in the terminal and not
  saved.
- **In the background.** No terminal window. The program can still open
  windows of its own, and what it prints is saved in a log file.
- **Without a window (headless).** The program is not told where your
  screen is, so an ordinary program cannot open windows. For programs that
  will not start without a screen, *Give it an invisible virtual screen
  (Xvfb)* provides one; this needs `xvfb-run`.
- **As a background service.** What the program prints goes to the system
  log, and *Restart automatically* starts it again *When it fails* or
  *Always*, but gives up after three starts within a minute. *Stop* and
  *Force Stop* end the service for good.

*Run With* in the context menu starts an item once in another of these ways,
*On an Invisible Virtual Screen*, or *With Arguments…*, without changing its
saved settings.

## Settings of an item

*Edit…* in an item's context menu opens the item editor. Its pages:

- **General**: name, icon, comment, *Pinned*, *Hidden*, groups and the
  preset.
- **How It Runs**: the way to run, the terminal and where the output goes.
- **Arguments and Environment**: fixed arguments, and with *Ask for more
  arguments at every launch* a question at each start that offers the last
  ones again; the working folder; your own environment variables.
- **Program**: what runs the file. An interpreter for scripts; Wine, Proton
  or umu-launcher with a *Windows folder* of your choice for Windows
  programs; a Java runtime for `.jar` files; or a command of your own.
  Launchers have no such page.
- **Administrator**: whether the item runs as administrator and how the
  password is asked. The page
  [Running programs as administrator](administrator.md) explains it.
- **Behaviour**: *Ask before running*, *Allow only one instance* (and then
  ask, restart it or only notify you), and *Notify when it ends*.
- **Shortcut and Login**: a global keyboard shortcut and a start at login.

*Show Advanced Settings* at the bottom of the editor adds the page
**Resources** (processor and disk priority, limits for processor and memory,
and *Time to stop*) and rarely needed settings on the other pages, such as
the Python environment of a script, whether an AppImage is mounted or
unpacked, the branch and command of a Flatpak, the delay before a service
restarts, and leaving short successful runs out of the notifications.

*Reset All…* removes every setting made for the item in this widget, and
with them its approval to run as administrator. In a folder whose settings
file is set to *Read and write*, it also empties the item's entry in that
file, for everybody who uses the folder. The order in which an item's
settings, a preset, the folder's file and the widget's defaults apply is
described under [Settings come in
layers](../README.md#settings-come-in-layers) in the README on GitHub.

A preset is a named set of run settings that any number of items share;
change the preset and all of them change. Presets are made on the *Presets*
page of the settings or with *Save Settings as Preset…* in the item editor,
and given to an item on its *General* page.

## Seeing what runs

- A badge on the icon shows that an item is running, and how many copies.
  In a panel, the widget's own icon shows the number of running items
  (Plasma 6.4 and newer).
- *1 running* (or however many there are) next to the search bar opens the
  list of running items. Each has a *Stop* button; once you pressed it,
  *Force Stop* takes its place. The context menu of a running item offers
  both at once.
- *Stop* asks the program to end and waits; after the *Time to stop*, 10
  seconds unless you change it, the program is ended by force.
- *Show Output* follows what a program prints while it runs outside a
  terminal window, and keeps the output of earlier runs.
- *Notify when it ends* sends a notification *When it fails* (the default),
  *Always* or *Never*, with the button *Run Again* and, when the output was
  saved, *Show Log*.
- *History…* lists the runs of an item with time, duration and result.
- Logs are limited so they do not grow without end: 10 logs for each item,
  10 MiB for one run and 100 MiB in all. With *Show Advanced Settings* on,
  the *Run Defaults* page changes these numbers under *Logs*.

<p align="center"><img src="output.png" alt="The output window of Convert Videos in front of the widget: the run is marked Running, and lines of the form “Converting video … of 600 (demo)” appear as the script prints them. The window has buttons to follow the output, show the details of the run, wrap lines, copy everything, open it in an editor, clear the view and stop the program." width="720"></p>

## Several programs at once

- Select items with Ctrl or Shift. The bar that appears runs them *All at
  Once* or *One After Another*, the second with *Stop at the first failure*
  if you wish.
- Items in such a batch that run as administrator share one password prompt
  (one for every 32 of them).
- *Save as Chain…* keeps the batch as an item of its own. *Edit Chain…* in
  its context menu sets the name and icon, the order of the steps, arguments
  for a single step, whether the steps run one after another or all at once
  (and, one after another, in the background or in one terminal window), a
  shortcut and a start at login. A chain holds up to 64 steps and cannot
  contain another chain.
- A chain asks before it starts when *Ask before running* is on in the chain
  itself or for one of its steps; a step that asks for the administrator
  password does not count. *Notify when it ends* follows the *Run Defaults*
  page unless the chain sets it itself. The advanced setting *Only after*
  gives a time, and a run that succeeds in less is not announced. For a
  chain it has to be set in the chain itself, and a chain in which a step
  failed or was left out is announced however short it was.

## KRunner, shortcuts and start at login

- **KRunner.** The items show up in KRunner (Plasma's search bar) and in the
  search of the application launcher after two letters, with the extra
  actions *Run in Terminal*, *Run as Administrator*, *Open Containing
  Folder* and *Show Output*. This works while the widget is on the desktop
  or in a panel and *Offer the items in KRunner and in the launcher search*
  is on, on the *Shortcuts and KRunner* page of the settings.
- **Global shortcuts.** Any item or chain can get a keyboard shortcut on its
  *Shortcut and Login* page. A key that is already taken is reported, with
  the name of what uses it when that is known. Turning off *Use the
  shortcuts of the items* on the *Shortcuts and KRunner* page removes the
  shortcuts from System Settings and frees the keys; turning it on brings
  them back.
- **Start at login.** *Start it when I log in* on the same page starts an
  item or chain at every login, after a *Delay* if you set one, also when
  the widget is not on screen. *Restart* starts it again when it fails or
  always, but only for items and chains that do not run in a terminal
  window. Items that run as administrator, launchers that are not trusted
  and chains that contain one cannot start at login. The *Shortcuts and
  KRunner* page lists everything that starts at login.

## Look and layout

The *Appearance* page of the settings sets most of this.

- Three layouts: icons, a list or compact tiles, in four sizes. With icons,
  the name can take one to three lines.
- Tabs: one for each folder or one for each file kind, your own groups, and
  an *All* tab. *Add to Group* in the context menu puts an item into a
  group.
- A search bar that takes your typing at once, and a filter by kind.
- Sorting by name, kind, most used, recently used or your own order, with
  pinned items first.
- Launch with a single or a double click: like the rest of Plasma, or your
  own choice.
- In a panel the widget is an icon that opens the items in a popup, which
  can close by itself after a launch.

## Extra programs for some features

- Wine, Proton or umu-launcher: Windows programs.
- A Java runtime: `.jar` files.
- `flatpak`: Flatpak references and bundles.
- `unsquashfs`: icons and details of AppImages packed with lzo, lz4 or the
  old lzma format.
- libfuse2: mounting older AppImages. Without it they are unpacked first,
  except those of the oldest format (type 1), which need it to start.
- `xvfb-run`: the invisible virtual screen.
- `stdbuf`: the advanced setting *Show output at once*, for programs other
  than Python scripts.
- `gpg`: checking AppImage signatures.
- `xhost`: windows of programs that run as administrator, on an X11 display
  that has no Xauthority file.
- sudo, kdesu or run0: asking for the administrator password in another way
  than with pkexec.

The settings show what was found:

- The *File Types* page, under *Found on this system*: Wine, Proton and
  umu-launcher, the Java runtimes, `flatpak` and `unsquashfs`. *Detect
  Again* looks once more, for example after you installed one of them.
- The *Run Defaults* page, with *Show Advanced Settings* on, under *Tools on
  this system*: the terminals, the ways to ask for the administrator
  password, `xvfb-run`, `xhost` and `stdbuf`.
- The *Security* page says when `gpg` is missing.

An item whose interpreter or runner is missing says so when you start it and
under *Details…*. For Wine, Java, `unsquashfs`, libfuse2, `xvfb-run`,
`xhost` and kdesu, on Fedora, Debian / Ubuntu and Arch Linux, *Copy Install
Command* copies the command that installs them. A missing `unsquashfs` is
reported only on the *File Types* page; an item just lacks its own icon.

Super Launchbox on GitHub:
https://github.com/Cir0cuit/plasma-super-launchbox
