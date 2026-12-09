@echo off
rem UltimateAISkill: find a Python 3.10 or newer to run scripts\uas.py with. It installs nothing and changes nothing.
rem Each candidate is run only as "<python> --version", never with no arguments (that opens the Microsoft Store).
rem
rem Output, one line per Python found, best first:
rem   FOUND <version> <where> <launcher>    fits: use <launcher> (a command name or a full path) for uas.py
rem   TOO_OLD <version> <where> <launcher>  older than 3.10
rem   NONE                                  no Python 3.10 or newer was found (then see references\python-setup.md)
rem <where>: path (a command on PATH), codex (the Python that the Codex app keeps for itself), windows.
rem Exit code 0 when one fits, 1 when none does.
setlocal EnableExtensions DisableDelayedExpansion
set "UAS_FOUND=0"
call :try path python
call :try path python3
call :try windows py -3
call :try codex "%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe"
for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python3*") do call :try windows "%%~fD\python.exe"
for /d %%D in ("%ProgramFiles%\Python3*") do call :try windows "%%~fD\python.exe"
if "%UAS_FOUND%"=="0" (
    echo NONE
    exit /b 1
)
exit /b 0

:try
rem %1 where, %2 program (a name on PATH or a full path), %3 optional argument such as -3
set "UAS_WHERE=%~1"
set "UAS_PROG=%~2"
set "UAS_ARG=%~3"
set "UAS_V="
set "UAS_MA="
set "UAS_MI="
rem a full path that does not exist is not started at all
if not "%UAS_PROG:\=%"=="%UAS_PROG%" if not exist "%UAS_PROG%" exit /b 0
for /f "tokens=1,2" %%a in ('call "%UAS_PROG%" %UAS_ARG% --version 2^>nul') do if "%%a"=="Python" set "UAS_V=%%b"
if not defined UAS_V exit /b 0
for /f "tokens=1,2 delims=." %%a in ("%UAS_V%") do (
    set "UAS_MA=%%a"
    set "UAS_MI=%%b"
)
rem the Store stand-in answers "Python was not found": a version is digits only
echo(%UAS_MA%| "%SystemRoot%\System32\findstr.exe" /r /x "[0-9][0-9]*" >nul || exit /b 0
echo(%UAS_MI%| "%SystemRoot%\System32\findstr.exe" /r /x "[0-9][0-9]*" >nul || exit /b 0
set "UAS_LAUNCHER=%UAS_PROG%"
if defined UAS_ARG set "UAS_LAUNCHER=%UAS_PROG% %UAS_ARG%"
set "UAS_OK=0"
if %UAS_MA% GTR 3 set "UAS_OK=1"
if %UAS_MA% EQU 3 if %UAS_MI% GEQ 10 set "UAS_OK=1"
if "%UAS_OK%"=="1" (
    echo FOUND %UAS_V% %UAS_WHERE% %UAS_LAUNCHER%
    set "UAS_FOUND=1"
) else (
    echo TOO_OLD %UAS_V% %UAS_WHERE% %UAS_LAUNCHER%
)
exit /b 0
