#!/bin/sh
# UltimateAISkill: find a Python 3.10 or newer to run scripts/uas.py with. It installs nothing and changes nothing.
# Each candidate is run only as "<python> --version", never with no arguments.
#
# Output, one line per Python found, best first:
#   FOUND <version> <where> <launcher>    fits: use <launcher> (a command name or a full path) for uas.py
#   TOO_OLD <version> <where> <launcher>  older than 3.10
#   NONE                                  no Python 3.10 or newer was found (then see references/python-setup.md)
# <where>: path (a command on PATH), codex (the Python that the Codex app keeps for itself), python.org,
# homebrew, system, windows. Exit code 0 when one fits, 1 when none does.

found=0
seen='|'

report() {  # $1 version, $2 where, $3 launcher
    major=${1%%.*}
    rest=${1#*.}
    minor=${rest%%.*}
    case $major$minor in '' | *[!0-9]*) return ;; esac
    if [ "$major" -gt 3 ] || { [ "$major" -eq 3 ] && [ "$minor" -ge 10 ]; }; then
        echo "FOUND $1 $2 $3"
        found=1
    else
        echo "TOO_OLD $1 $2 $3"
    fi
}

version_of() {  # prints the version a Python reports, or nothing
    out=$("$@" --version 2>&1) || return 0
    case $out in
        'Python '[0-9]*) v=${out#Python }; echo "${v%% *}" ;;
    esac
}

try() {  # $1 where, $2 program (a name on PATH or a full path), $3 optional argument such as -3
    case $seen in *"|$2 $3|"*) return ;; esac
    seen="$seen$2 $3|"
    if [ -n "$3" ]; then v=$(version_of "$2" "$3"); else v=$(version_of "$2"); fi
    if [ -n "$v" ]; then
        if [ -n "$3" ]; then report "$v" "$1" "$2 $3"; else report "$v" "$1" "$2"; fi
    fi
}

system=$(uname -s 2>/dev/null)

# 1. a command on PATH: kept as a name, so the usual permission rules for "python3 .../uas.py" still match
for name in python3 python; do
    where=$(command -v "$name" 2>/dev/null) || continue
    case $where in /*) ;; *) continue ;; esac
    # Apple's /usr/bin/python3 without the developer tools only opens a window that offers to install them
    if [ "$system" = Darwin ] && [ "$where" = /usr/bin/python3 ] && ! xcode-select -p >/dev/null 2>&1; then
        continue
    fi
    try path "$name"
done

# 2. the Python that the Codex app keeps for itself
codex="$HOME/.cache/codex-runtimes/codex-primary-runtime/dependencies/python"
for p in "$codex/bin/python3" "$codex/python3" "$codex/python.exe"; do
    [ -f "$p" ] && try codex "$p"
done

# 3. other places
case $system in
    Darwin)
        for p in /Library/Frameworks/Python.framework/Versions/3.*/bin/python3; do
            [ -f "$p" ] && try python.org "$p"
        done
        for p in /opt/homebrew/bin/python3 /usr/local/bin/python3; do
            [ -f "$p" ] && try homebrew "$p"
        done
        ;;
    MINGW* | MSYS* | CYGWIN*)
        if command -v py >/dev/null 2>&1; then try windows py -3; fi
        if [ -n "$LOCALAPPDATA" ] && command -v cygpath >/dev/null 2>&1; then
            local_app=$(cygpath -u "$LOCALAPPDATA")
            for p in "$local_app"/Programs/Python/Python3*/python.exe; do
                [ -f "$p" ] && try windows "$p"
            done
        fi
        ;;
    *)
        for p in /usr/bin/python3.1[0-9] /usr/local/bin/python3.1[0-9]; do
            [ -f "$p" ] && try system "$p"
        done
        ;;
esac

if [ "$found" -eq 0 ]; then
    echo NONE
    exit 1
fi
exit 0
