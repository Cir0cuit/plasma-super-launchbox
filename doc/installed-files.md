<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
# Installed files and uninstalling

Super Launchbox is a widget for the KDE Plasma 6 desktop that shows the
scripts and programs in your folders as icons and runs each one in the way
you choose. It consists of the widget and its compiled modules, which belong
to your user, and helper programs, which are installed as root. This page
lists what the installer and the widget put on your computer and where, says
why root is needed, and describes what `uninstall.sh` removes, asks and keeps.

## Installed as root

Everything that `install.sh` puts into these places has `superlaunchbox` in
its file name or path.

- The helper programs, in `/usr/local/libexec/superlaunchbox` (where
  `/usr/local` is a link, in the folder it points to):
  - `slb-root-helper` starts programs as administrator.
  - `slb-root-helper-nopasswd` is its copy for starts through sudo without
    a password (passwordless sudo), an optional set-up.
  - `slb-sudoers` and `slb-sudoers-find` set up, find and remove the sudo
    rules for that, and the optional rule that lets you stop administrator
    programs without a password (the stop rule).
  - `slb-run` runs a program inside a terminal window.
- The actions for polkit, the system service that asks for the
  administrator password: `io.github.cir0cuit.superlaunchbox.policy` and
  `io.github.cir0cuit.superlaunchbox.sudoers.policy`, in
  `/usr/share/polkit-1/actions/`.
- The KRunner plugin, in `/usr/share/krunner/dbusplugins/`.
- The notification settings, in `/usr/share/knotifications6/`.
- The icon, in `/usr/share/icons/hicolor/scalable/apps/`.

## Why root is needed

- The helper that runs programs as administrator must be owned by root and
  writable by nobody else; otherwise anything that runs as you could replace
  it. The polkit actions name its exact path.
- polkit reads its actions only from system folders, which belong to root.

## Installed for your user

- The widget, in
  `~/.local/share/plasma/plasmoids/io.github.cir0cuit.superlaunchbox`.
- The compiled code that the widget loads, in
  `~/.local/share/superlaunchbox/modules`:
  - `builds` holds the QML modules and `slb-probe`, a program that reads
    icons and details from AppImages and Windows programs, and the
    signatures of AppImages. The build in use and the one before it are kept.
  - `source` is a copy of the source they are compiled from.
  - `status.ini` says which build the widget loads, and `rebuild.log` is the
    log of the last build.
- The service that compiles this code again after an upgrade of Qt or the KDE
  libraries, `superlaunchbox-rebuild.service` in `~/.config/systemd/user`. It
  runs when Plasma starts, and ends at once when nothing has changed.
- The switch that turns the KRunner plugin on, in `~/.config/krunnerrc`.
- The folder `build` in the source folder, with the compiled helper programs.
  `uninstall.sh` reads there what was installed and where, so keep it until
  you have uninstalled.

## Created while you use it

In your home folder:

- For each widget: its history and logs, its approvals (which programs you
  allowed to run as administrator), the arguments you typed at a start, and
  backups of its settings, in `~/.local/state/superlaunchbox`.
- The icon cache, in `~/.cache/superlaunchbox`.
- Whether *Show Advanced Settings* is on, in
  `~/.config/superlaunchbox-ui.conf`.
- The default folder for Windows programs run with Proton, in
  `~/.local/share/superlaunchbox/prefixes/proton-default`. Wine uses
  `~/.wine` and umu-launcher `~/Games/umu/umu-default`. A program that
  already lies inside a folder of this kind (below its `drive_c`) uses that
  one, and you can choose another folder for each item.
- Items that start at login, as systemd user units in
  `~/.config/systemd/user`, named `app-superlaunchbox-….service`. Their
  scripts and logs are in `~/.local/state/superlaunchbox`.
- The global shortcuts of the items, in Plasma's own shortcut settings.
- The settings of each widget, such as its folders and items, in Plasma's
  own settings for its widgets.
- The names, icons and run settings of a folder's items, in a file named
  `.launchbox.json` in that folder, only when you turned this on for the
  folder or exported them.
- Temporary files of running programs, in
  `/run/user/<number of your account>/superlaunchbox`.

As root, only when you use the feature:

- Protected copies, in `/usr/local/libexec/superlaunchbox/adopted/`: copies
  of your programs that only the administrator can change and that run in
  their place as administrator.
- The optional stop rule, for stopping administrator programs without a
  password after a Plasma restart:
  `50-io.github.cir0cuit.superlaunchbox-stop.rules` in
  `/etc/polkit-1/rules.d/`, with a status file in `/var/lib/superlaunchbox`.
- Passwordless sudo: the rule in `/etc/sudoers.d/`, named
  `90-superlaunchbox-helper-` or `90-superlaunchbox-account-` followed by
  the number of your account, and your choice and approved programs in
  `/var/lib/superlaunchbox`.
- Copies of sudo rule files that were removed on the *Security* page of the
  widget's settings, in `/var/lib/superlaunchbox/removed-sudoers`.

## Uninstalling

Remove the widgets from the desktop and the panels first. Removing a widget
deletes its settings and its history, logs, approvals and typed arguments,
and frees its global shortcuts. Approvals to start without a password and
protected copies are not deleted with it: remove them on the *Security* page
first, or let `uninstall.sh` remove them. Its items that start at login stay
too, and a notification offers to remove or keep them. Then, in the source
folder:

```bash
./uninstall.sh
systemctl --user restart plasma-plasmashell.service
```

Run the script as your normal user; it asks for the password itself. It
removes:

- the widget, its compiled modules with the service that rebuilds them, the
  KRunner switch and the *Show Advanced Settings* file of your user;
- as root, everything listed under [Installed as root](#installed-as-root),
  the protected copies and the optional stop rule;
- as root, passwordless sudo *Only for Super Launchbox* for every account,
  with the choices and the lists of approved programs.

If the files installed as root could not be removed completely, for example because the
password was refused, the script says that it is still installed and ends
with an error. Run it again.

### What the script asks

It asks about three things that you may want to keep. Answer in advance
with these options; without a terminal, everything is kept.

- `--remove-login-units` or `--keep-login-units`: the items set to start at
  login. Those that run in a terminal window or through the helper programs
  would fail at every login once the helpers are gone; the script marks them
  and offers to remove just those. The others keep starting at login without
  the widget, as long as `~/.local/state/superlaunchbox` is kept: they use
  files in it.
- `--remove-shortcuts` or `--keep-shortcuts`: the global shortcuts, which do
  nothing without the widget.
- `--remove-account-sudo` or `--keep-account-sudo`: passwordless sudo *For
  my whole account*, if Super Launchbox set it up for you. Without an answer
  it is kept. Such rules of other accounts are never removed; the script
  names them and the file to delete as root.

### What stays

- The icon cache, the folders for Windows programs, the files of items that
  still start at login, and the history, logs and approvals of widgets you
  did not remove. The script prints the paths of the Super Launchbox folders
  in your home folder that still exist, so you can delete them yourself.
- The `.launchbox.json` files in your folders, and the source folder with
  its `build` folder.
- A sudo rule made outside Super Launchbox that names the helper. The script
  names its file and never changes it. Remove the rule on the *Security*
  page before you uninstall. If the page leaves the file alone, edit it as
  root with `visudo -f` followed by the name of the file.
- The copies of removed sudo rule files. Delete them as root when you no
  longer need them.

Super Launchbox on GitHub:
https://github.com/Cir0cuit/plasma-super-launchbox
