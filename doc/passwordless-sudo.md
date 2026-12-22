<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
# Starting administrator programs without a password

Super Launchbox is a widget for the KDE Plasma 6 desktop that shows the
scripts and programs in your folders as icons and runs each one in the way
you choose, also as administrator. Such programs normally ask for a password
at every start. This page covers the optional set-up that lets them start
without one, through sudo: the two kinds, how to set them up and remove
them, which programs may then start, the rules for approved programs, and
sudo rules that were made outside Super Launchbox.

Nothing on this page is active until you set it up. How administrator
programs are approved and checked in general is described on the page
[Running programs as administrator](administrator.md).

## The two kinds

Everything is set up and removed on the *Security* page of the widget's
settings, under *Passwordless sudo*.

<p align="center"><img src="security.png" alt="The Security page of the settings. Under Running as administrator: status Ready, the method that asks for the password (pkexec, a system dialog) with the other methods that are available, and the note that stopping programs after a Plasma restart asks for the administrator password, with the button Allow Without Password. Under Passwordless sudo: Only for Super Launchbox, marked Recommended and not set up, with a Set Up button; and For my whole account, marked Not recommended and off, with its own Set Up button." width="620"></p>

- **Only for Super Launchbox** (recommended). sudo starts one program
  without a password: a copy, made for this purpose, of the Super Launchbox
  helper, the small program that belongs to root and starts your programs
  as administrator. sudo in a terminal and everything else that asks for
  the administrator password keep asking.
- **For my whole account** (not recommended). sudo stops asking for your
  password for every command, so every program you run could act as
  administrator without asking you, and so could anyone at your unlocked
  computer. Set it up only on a computer that you alone use.

## Setting it up and removing it

Press *Set Up…* next to the kind you want and read the dialog. Your computer
asks for the administrator password once. *Remove…* in the same place takes
the rule back, again with the administrator password. sudo then asks for
your password again, unless another rule still allows it.

Setting up either kind also ticks *Offer "sudo without a password" for
programs that run as administrator* on the same page, which adds *sudo
without a password* to the choices of *Run as administrator with*. To use
it for every such program, tick *Make it the default for programs that run
as administrator* in the dialog; to use it for single items, choose it on
the *Administrator* page of the item editor.

Programs started this way work in every run mode, also without a terminal.
sudo is never given the chance to ask. If it does not allow the start, an
item that is set to this method itself does not start, and the message says
how to fix it; an item that only follows the default asks for the password
in another way. *Check Again* on the *Security* page shows what sudo allows
right now.

Removing *Only for Super Launchbox* also clears its list of approved
programs and sets the choice described in the next section back to *Only
programs I approve*. Items that are set to *sudo without a password*
themselves would then fail to start, so the dialog offers to stop offering
that method; they ask for a password again in another way. While *For my
whole account* is on, programs keep starting without a password until that
rule is removed too.

## Which programs start without a password

With *Only for Super Launchbox* you choose under *Which programs start
without a password*. Changing the choice asks for the administrator
password.

- **Only programs I approve** (recommended). Each program asks for your
  password once, the first time it starts this way, and again only when it
  changes. Other programs that run as you can start the approved programs
  too, exactly as approved, but nothing else.
- **Any program (less safe)**. No program set to *sudo without a password*
  asks for a password. Each one is still approved once in the widget's own
  dialog, with *Approve and Run*, and again after a change; that approval
  needs no password. Other programs on your account could use the rule to
  start any program as administrator, so choose this only if you trust the
  software you run. Every start is written to the system log, and you can
  switch back at any time.

The approved programs are listed under *Approved programs* on the same page,
together with the programs approved to run as administrator with a password.
A program has one line for each approval and one *Remove* button that takes
both away. Removing needs no password.

## Rules for approved programs

With *Only programs I approve*, the approval is stricter than the ordinary
one, because no password stands between the approval and later starts.

- **Only files that the administrator alone can change.** The program, the
  interpreter that runs it and its working folder must belong to root, and
  nobody else may be able to change them or a folder above them. A script of
  your own is first stored as a protected copy (a copy in a system folder
  that only the administrator can change), and the copy is what starts.
  Changes to the original are used only after the copy is updated, as
  [Protected copies](administrator.md#protected-copies) on the page about
  running as administrator describes, and approved again.
- **Not from network drives.** A file or folder on a network drive or
  another file system of that kind (NFS, SMB, sshfs and the like) cannot be
  approved, even when it belongs to root. For the item's own file the widget
  offers a protected copy.
- **The working folder.** Unless you choose one, the program starts in its
  own folder (for a protected copy, the folder of the copy), or in `/` where
  it would otherwise start in your home folder.
- **Everything is shown and recorded.** The approval dialog shows the
  command, the working folder, every variable the program gets and its
  limits, and warns about variables that point into folders you can change.
  When pkexec asks for the password of the approval, its dialog shows the
  same details once more. Later starts must match in all of this, including
  arguments typed at the start; a start that differs shows what changed and
  asks for a new approval. An item has
  one such approval at a time, so an item that you start with changing
  arguments asks at every change. When the file itself has changed, two
  questions follow each other: the ordinary approval or, for a protected
  copy, the offer to update it, then the approval for starting without a
  password.
- **Not with risky variables.** An item that has *Pass every environment
  variable* ticked and sets a variable that changes how programs load code,
  such as `LD_PRELOAD`, cannot be approved.
- **Batches and chains.** A program that is not approved yet is not started
  as part of a batch or chain; start it on its own once. A program that was
  approved while it ran in a terminal window is refused there too, because
  in a batch it would run in the background.

Two kinds of program deserve a second thought before you approve them, and
the dialog says so: a program with windows, such as a file manager, an
editor or a terminal, can be used to start other programs; and a program in
a terminal reads what is typed there, by whoever starts it.

No approval covers files that the program reads by itself, as
[What it cannot protect against](administrator.md#what-it-cannot-protect-against)
on the page about running as administrator explains. Here no password
dialog stands between a change to such a file and the next start, so approve
only programs that do not read scripts or settings you can change.

## Rules made outside Super Launchbox

sudo may already let your account run every command without a password
through a rule that was made some other way, for example while the system
was set up. The *Security* page shows such a rule and, when it can find it,
names the file that holds it. It looks in sudo's main settings file and in
the files directly in `/etc/sudoers.d`. A rule that covers only certain
other commands, or only lets your account act as another user who is not
root, is not shown.

- When the file holds nothing but that one rule for your account, the page
  can remove it for you. Super Launchbox checks sudo's settings, keeps a
  copy of the file that only the administrator can read (the page
  [Installed files and uninstalling](installed-files.md) says where),
  removes the file and checks again. If the second check fails, the file is
  put back.
- Any other file is left alone: one that holds other settings as well, one
  whose rule applies to a group or to all users, and sudo's main settings
  file. The page says which case it is; whoever set up sudo on the computer
  can remove the rule there.

Two things to know before you remove a rule for your whole account:

- If no other rule lets your account use sudo, sudo will not work for it
  afterwards; the dialog tells you when this is the case. The buttons on
  the *Security* page keep working, because they ask for the administrator
  password in a system dialog, not through sudo.
- While *Offer "sudo without a password" for programs that run as
  administrator* is ticked, the dialog can first set up *Only for Super
  Launchbox*, so that programs you approve there can still start without a
  password. Your computer then asks for the administrator password twice.

*Only for Super Launchbox* can also be set up while a rule for your whole
account is in place. That rule lets everything through for as long as it is
there; once it is removed, the rule for Super Launchbox takes over.

A rule that lets the Super Launchbox helper itself, not its copy for this
purpose, start without a password lets any program that runs as you start
any program as administrator. Super Launchbox does not need such a rule. The
*Security* page warns while one is in place and removes it with *Remove the
Older Rule…* when its file holds only that rule.

Super Launchbox on GitHub:
https://github.com/Cir0cuit/plasma-super-launchbox
