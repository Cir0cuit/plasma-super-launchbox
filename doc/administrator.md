<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
# Running programs as administrator

Super Launchbox is a widget for the KDE Plasma 6 desktop that shows the
scripts and programs in your folders as icons and runs each one in the way
you choose. One of those ways is as administrator (root). This page explains
what happens then: how the password is asked, what an approval remembers,
what a protected copy is, which checks run before every start, how such a
program is stopped, and what all of this cannot protect against.

## Which items can run as administrator

Scripts, programs, AppImages, Java programs and `.desktop` launchers can.
Windows programs, Flatpak references and bundles, and launchers that only
open a link cannot. Neither can a chain (an item that runs several others),
but its steps can.

An item runs as administrator when *Run as administrator* is ticked on the
*Administrator* page of its editor, or for one run with *Run as
Administrator* in its context menu. An item that is set this way offers *Run
as Normal User* there instead. Only the item itself can carry this setting:
a preset (settings shared by several items), the widget's defaults and a
folder's settings file `.launchbox.json` cannot make anything run as
administrator.

A few things work differently for these items:

- They cannot start at login.
- As a background service they do not restart by themselves, and what they
  print is saved in a log file, not in the system log.
- An AppImage is unpacked before it runs, unless the advanced setting
  *Start AppImages* is set to *Mount it (starts faster)*. AppImages of the
  oldest format (type 1) cannot be unpacked and start as they are.
- Items that are started together share the password prompt and therefore
  one method: *sudo without a password* when all of them are set to it,
  otherwise the default from the *Run Defaults* page or, where that cannot
  be used, pkexec, run0 or kdesu. Items set to run in a terminal window then
  run in the background.

## How the password is asked

*Run as administrator with* chooses the method, for all items on the *Run
Defaults* page of the settings and for one item on its *Administrator* page.
The *Security* page shows which methods this computer has.

- **pkexec**, the default: a system dialog asks for an administrator
  password and shows the command.
- **sudo**: sudo asks for your password in a terminal window. An item that
  runs without a terminal uses pkexec, run0 or kdesu instead.
- **kdesu**: asks for your password, or for the root password, depending on
  how your system is set up.
- **run0**: a system dialog, like pkexec. It needs systemd 257 or newer.
- **sudo without a password**: no dialog at all. It is off until you set it
  up; the page
  [Starting administrator programs without a password](passwordless-sudo.md)
  covers it.

pkexec, sudo and kdesu are started so that they ask at every start and do
not remember the password. run0 has no setting for this: the system's own
rule for it decides whether it asks again at the next start.

## What happens at a start

1. The widget checks the program and shows what it found. A program that
   was not approved yet, or that changed, needs your approval first.
2. The method you chose asks for the password. What it starts is not your
   program but `slb-root-helper`, a small program that belongs to root, with
   your program and its arguments on its command line. The widget never
   starts anything as administrator itself.
3. The helper repeats the checks as root.
4. The helper starts the program through systemd, with a clean environment,
   and writes the start to the system log.

## Approving a program

The first time a program runs as administrator, Super Launchbox asks you to
approve it. The dialog shows the file, its owner, size and date, and how the
password will be asked. *Approve and Run* approves it and goes on to the
password. Ticking *Run as administrator* in the item editor asks the same
question, with the button *Allow*.

The approval remembers exactly this file and this command:

- the file itself: its size, its dates and a checksum of its content;
- its saved arguments, and whether more are asked at every start;
- the environment variables and the working folder;
- the program that runs it, such as the interpreter of a script;
- whether it may open windows, and whether every environment variable is
  passed to it;
- for a launcher, its command and the chosen default action.

When any of this changes, the dialog shows what changed and asks again,
also when a launcher is rewritten while a dialog of its start is still open.
Arguments that you type at the start (with *With Arguments…*, or when the
item asks for more at every start) are not part of the approval. With
pkexec, the password dialog shows them as part of the command.

The *Security* page of the settings lists every approved program under
*Approved programs*. *Remove* takes an approval back at once, and the
program asks again the next time it runs as administrator.

## Protected copies

A script in your home folder can be changed by any program that runs as you.
If such a script runs as administrator, another program could add its own
commands to it first. A protected copy rules that out. When a program you
can change is about to run as administrator, the dialog offers *Make a
Protected Copy…* next to *Approve and Run*.

- The copy is made of the item's own file, in a system folder that only the
  administrator can change; the page
  [Installed files and uninstalling](installed-files.md) names the folder.
  Making it asks for administrator permission once and approves the program
  as well.
- For a `.desktop` launcher, the item's own file is the launcher, not the
  program it starts. Add that program to the widget as an item of its own
  to give it a protected copy.
- From then on the copy runs whenever the item runs as administrator. A run
  without administrator rights uses the original.
- The original stays where it is and you keep editing it. The copy keeps the
  old version until you update it. When the size or the modification date of
  the original has changed since the copy was made, a dialog says so each
  time you start the item as administrator. *Update the Protected Copy…*
  asks for administrator permission once more, replaces the copy and goes on
  with the start; *Run Anyway* runs the old version. If the command needs a
  new approval as well, *Approve and Run* takes the place of *Run Anyway*.
- In a chain, or when you start several items together, the existing copy
  runs without this question. *Details…* in the context menu then lists the
  change under *Problems*.
- *Stop Using the Protected Copy…* on the *Security* page removes the copy,
  which asks for administrator permission once more. The original then
  needs a new approval before it runs as administrator.

A copy can also be made of a program on a drive that the desktop mounted for
you below `/media` or `/run/media`.

## Checks before every start

The helper refuses to start a program when:

- another user could change the file, one of the folders it is in, or the
  program that runs it, through permissions or through extra access rules
  (ACLs). Your own group counts as you only while nobody else is a member of
  it. When the interpreter of a script is itself a script, its interpreter
  is checked too;
- the file has changed since you approved it;
- the file is on a drive that does not allow running programs;
- the path of the program or of the item's file contains a line break, a
  tab or another control character, or a character that changes the
  direction of text, so it could not be shown as it is written. Such a
  program runs as administrator only after the file or folder is renamed.

In these cases Super Launchbox warns before every start, also of an approved
program, and goes on when you press *Run Anyway*:

- the file belongs to you, which is what
  [Protected copies](#protected-copies) are for;
- it is in a shared folder such as `/tmp`, where every user can create
  files;
- it is on a network drive or another mounted file system whose content can
  be changed from outside this computer;
- the program that a launcher starts is reached through a symbolic link. The
  checks and the approval then apply to the file the link points to.

*Do not warn about this again* switches a warning off for one item, and
*Hidden warnings* on the *Security* page brings it back. An item that is
itself a symbolic link is checked, approved and started as the file the
link points to; the approval dialog names both.

The widget makes these checks itself before it asks for the password, so
you normally see a finding before you type anything, together with buttons
that fix what they can: *Remove Write Access for Others*, *Make a Protected
Copy…*, or *Copy Fix Command* for an access rule. A check that only the
helper can make shows as a refused start after the password.

## What the program gets

- **A clean environment.** The program does not inherit the environment of
  your session. It gets a fixed search path
  (`/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin`), root's
  home folder, your language settings, and the variables you set for the
  item. Variables that change how programs load code, such as `LD_PRELOAD`
  and `PYTHONPATH`, are left out even if you set them; the item editor marks
  them. *Pass every environment variable* on the *Administrator* page (with
  *Show Advanced Settings* on) lets them through, except for fixed ones
  such as `PATH`.
- **Windows only when allowed.** A program running as administrator can open
  windows on your screen only when *Allow it to open windows on your screen*
  is ticked for the item. It is off by default.
- **Your limits.** The priorities and the limits for processor and memory
  that you set for the item apply here too.

## What the password covers

With pkexec, sudo, kdesu and run0, the command line of the helper is fixed
before the password is asked, and pkexec shows it in its dialog. It holds
the program and its arguments, whether the program may open windows, and
whether every environment variable is passed. Nothing that happens
afterwards can change these.

The working folder, the environment variables, the resource limits and the
record of the approved file are not on that command line. The widget sends
them to the helper after the password was given, over a connection that
only your account can use. A program that already runs as you could take
the widget's place on that connection while the password dialog is open. It
could send a different working folder, other variables or other limits, or
leave out the record of the approved file, so that a change it made to a
script of yours goes unnoticed. The filter for variables described above
applies to whatever is sent.

What you can do about it:

- Let a script that depends on a certain folder or variable set them itself,
  in its own lines, and do not rely on the settings of the item for them.
  What is written in a protected copy cannot be changed this way.
- Or start such a program through *sudo without a password* with *Only
  programs I approve*. There the approval records the working folder and
  the variables, and the helper refuses a start that differs.

## Stopping a program

systemd keeps a program and everything it starts together, so *Stop* ends
all of it, without another password.

A program that runs as administrator keeps running when Plasma restarts, and
the widget finds it again. Stopping it after that opens the system's
password dialog. If you close the dialog, the program keeps running and the
widget reports "Could not stop the program". A *Stop* that was under way
when Plasma restarted is not carried on by the widget: the program shows as
running again until you press *Stop* once more, unless systemd was already
ending it, and then it shows as stopping. A terminal window that is only
still open after its program ended closes without a password.

Only *Stop* and *Force Stop* open that dialog. If the program is still
running when its *Time to stop* has passed after *Stop*, the widget tries to
end it by force without asking for the password. Where the system does not
allow that, the list of running items says "The program is still ending.
“Force Stop” ends it at once." Press *Force Stop*, or wait: systemd ends the
program by force after its own time limit, 90 seconds unless your
distribution sets another.

To stop such programs without a password, open the *Security* page and
press *Allow Without Password…* next to *After a Plasma restart*. Your
computer asks for the administrator password once, and *Ask for Password
Again…* in the same place takes the permission back. The installer adds the
permission as well when it is run, in the folder with the source of Super
Launchbox, as:

```bash
./install.sh --polkit-stop-rule
```

What the permission covers:

- It applies to every account on the computer. Each account can stop only
  the programs Super Launchbox started for it, and only from its active
  session at the computer itself. Other programs that run as you can stop
  them too.
- It never lets anyone start anything.
- It covers *Stop* only; *Force Stop* still asks for the password.
- It covers user names of up to 32 lowercase letters, digits and `_` that do
  not start with a digit. Other users keep the password prompt.

## The record

The helper writes every start as administrator to the system log under the
name `slb-root-helper`, with the number of your account, the method and the
full command. It also records every protected copy it makes or removes,
every approval to start without a password that is given or removed, and
every start it refused for want of such an approval. Line breaks and other
control characters in file names appear as `?`.
`journalctl -t slb-root-helper` shows the entries; run it with sudo, or as
root, if your account may not read the system log.

## What it cannot protect against

- **The program itself.** A program that runs as administrator can change
  anything on the computer. Approve only programs you trust.
- **Programs that already run as you.** The checks make sure that only you
  and the administrator can change a program. Against programs under your
  own account they go only as far as
  [Protected copies](#protected-copies) and
  [What the password covers](#what-the-password-covers) describe.
- **Files the program reads by itself.** A script may read a settings file
  or run another script from your home folder. No approval and no protected
  copy covers those files, so they can change without a new question.

Super Launchbox on GitHub:
https://github.com/Cir0cuit/plasma-super-launchbox
