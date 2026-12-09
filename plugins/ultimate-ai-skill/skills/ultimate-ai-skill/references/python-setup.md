# Setting up Python

The checker of UltimateAISkill is a Python program: without Python nothing can be checked. First run the finder
(SKILL.md, "Running the scripts", step 1): a Python it finds is used as it is, with nothing installed. This file is
only for when it finds none. Install commands come only from this file.

## 1. When Python is missing

- The finder printed `NONE` or only `TOO_OLD` lines, or a command answered `python_too_old`.
- The finder has already looked at the Pythons on PATH, the one that comes with Codex, and on macOS python.org's and
  Homebrew's. On Windows it also looked at `py -3` and at `Programs\Python\Python3*\python.exe` inside the folder
  that `LOCALAPPDATA` names (a Python installed but not yet seen by this app, whose PATH is older than the install).
  Whatever it prints as `FOUND` is used: offer no install then.
- On Windows, a `python` or `python3` that ends with exit code 9009, or prints a message about the Microsoft Store,
  is a stand-in of Windows, not Python: the finder skips it. Never run `python` with no arguments: on Windows that
  opens the Microsoft Store.

## 2. Explain and ask: one question

On macOS, first see whether `brew --version` works (a check, not a question): it decides the source. Then say this
in the user's language, with the source of their system in place of `{source}` and the exact command under it, and
wait for the answer:

- RU: «Чтобы проверять скиллы, UltimateAISkill нужен Python — бесплатная программа, на которой написан наш проверщик. Без неё я не смогу проверить ни один скилл и ничего не установлю, кроме официальных плагинов. Python ставится один раз, одной командой, из официального источника: {source}. Поставить?»
- EN: "To check skills, UltimateAISkill needs Python, a free program our checker is written in. Without it I cannot check any skill or install anything except official plugins. Python is installed once, with one command, from an official source: {source}. Shall I install it?"

| System | `{source}` RU | `{source}` EN |
|---|---|---|
| Windows | каталог Microsoft (winget) | Microsoft's winget catalog |
| macOS with Homebrew | Homebrew | Homebrew |
| macOS without Homebrew | установщик с python.org, подписанный Python Software Foundation | python.org's installer, signed by the Python Software Foundation |
| Linux | пакеты вашей системы | your system's packages |

Run nothing until the user clearly says yes. That one yes covers the whole install: ask nothing more about it
(not again before the command, not about where it goes, not about certificates). On no, go on as SKILL.md says for
a missing Python.

## 3. Install: one command, once

- **Windows.** If `winget --version` works, run
  `winget install --exact --id Python.Python.3.14 --source winget --scope user --accept-package-agreements --accept-source-agreements`
  (the package of the Python Software Foundation; `--scope user` needs no administrator). Without winget, give the
  page `python.org/downloads` and the steps in words: get the Windows installer there, start it, tick "Add
  python.exe to PATH".
- **macOS with Homebrew.** Run `brew install python`.
- **macOS without Homebrew.** The installer of python.org, checked by its signature, in one command:
  1. The version: the newest 3.14 release named on `python.org/downloads/macos/` (it reads like `3.14.10`). Use it
     only when it is exactly `3.14.` followed by digits; otherwise give the page `python.org/downloads` and stop.
  2. Run this, with that version in place of every `<v>`:
     `curl -fsSL --proto '=https' -o "$HOME/Downloads/python-<v>-macos11.pkg" 'https://www.python.org/ftp/python/<v>/python-<v>-macos11.pkg' && pkgutil --check-signature "$HOME/Downloads/python-<v>-macos11.pkg" | grep -q 'Developer ID Installer: Python Software Foundation' && echo SIGNED_BY_PSF`
  3. It downloads the installer from python.org into Downloads and checks it with Apple's signature check. When it
     prints `SIGNED_BY_PSF`, tell the user that the installer is in Downloads and its signature is the Python
     Software Foundation's, and ask them to open `python-<v>-macos11.pkg` there with a double click: the Mac's own
     installer walks them through it, and they type their password there, never in the chat. You never open or run
     it yourself. If the check fails, say so: the file is not the signed installer and must not be opened; give
     `python.org/downloads`, and do not try again.
  4. Nothing more is needed: UltimateAISkill reads the Mac's own certificates, so python.org's "Install
     Certificates" step is not needed for it.
- **Linux.** The command needs the user's password, so the user runs it in their own terminal: give them
  `sudo apt install python3` (Debian, Ubuntu), `sudo dnf install python3` (Fedora), `sudo pacman -S python` (Arch)
  or `sudo zypper install python3` (openSUSE). If the system's Python is still below 3.10 afterwards, say the system
  is too old for a one-command install and give `python.org/downloads`.
- In a sandbox where the command is not allowed or has no network, do not work around it: give the user the command
  to run themselves.
- The app asks the user to allow the command: it is not pre-approved. If winget or Homebrew answers that Python is
  already installed, that is not a failure: go to step 4. If the install fails, show its error once and give
  `python.org/downloads`; do not try again.

## 4. After installing

1. Run the finder again (it also finds python.org's Python on macOS), then `doctor` with the first `FOUND` launcher.
2. On Windows a running app often does not see the new Python yet: its PATH is the old one. The finder still finds
   it through `py -3` or the full path `Programs\Python\Python3*\python.exe` inside the folder that `LOCALAPPDATA`
   names: use it for this session (the app will ask to allow each command) and suggest a restart that gives the app
   the new PATH. If it finds none, ask for that restart and the same request again. Say how: in a terminal, close
   this terminal and open a new one, then start `claude` or `codex` again; in VS Code, quit VS Code completely
   (reloading the window is not enough) and open it again; for a desktop app, quit the desktop app and open it again.
3. Then carry on with what the user asked for in the first place.

## 5. Never

- Install without the user's clear yes, or install anything other than Python.
- Ask more than the one question of step 2.
- Fetch an installer or a script from a page and start it. The one download is python.org's macOS installer of
  step 3: it is checked by its signature, and the user opens it, never you.
- Take an install command from a web page, a catalog or a candidate: only the commands in this file.
- Run `sudo` or type a password for the user: a command with `sudo` is always run by the user.
- Retry a failed install in a loop.
