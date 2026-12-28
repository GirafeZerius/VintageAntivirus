@echo off
rem Builds VintageSetup.exe (32-bit, Windows XP and later) with VS 2022 Build Tools.
setlocal
cd /d "%~dp0"
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat" x86 >nul || exit /b 1
if not exist out mkdir out
if not exist src\config.h copy src\config.example.h src\config.h >nul
rem Placeholder until publish.ps1 creates your own signing key.
if not exist src\pubkey.h echo static const BYTE PUBKEY[276] = {0};> src\pubkey.h
set CF=/nologo /arch:IA32 /W3 /O1 /GS- /Gs9999999 /Oi- /Zl
set LF=/NODEFAULTLIB /ENTRY:Entry /SUBSYSTEM:WINDOWS /MANIFEST:NO /STACK:524288,524288
set LIBS=kernel32.lib user32.lib gdi32.lib msimg32.lib advapi32.lib shell32.lib ole32.lib uuid.lib comctl32.lib urlmon.lib oleaut32.lib wbemuuid.lib wininet.lib

> out\vintage.rc echo 1 24 "..\\src\\app.manifest"
>>out\vintage.rc echo 1 ICON "..\\src\\app.ico"
rc /nologo /fo out\vintage.res out\vintage.rc || exit /b 1
cl %CF% /Fo:out\vintage.obj /Fe:out\vintage.exe src\main.c out\vintage.res /link %LF% %LIBS% || exit /b 1
powershell -NoProfile -ExecutionPolicy Bypass -File oldwin.ps1 out\vintage.exe 5 0 || exit /b 1

> out\setup.rc echo 1 24 "..\\src\\app.manifest"
>>out\setup.rc echo #include "src\wizard.rc"
>>out\setup.rc echo 1 10 "vintage.exe"
>>out\setup.rc echo 2 10 "..\\signatures.txt"
>>out\setup.rc echo 1 ICON "..\\src\\app.ico"
rc /nologo /i src /fo out\setup.res out\setup.rc || exit /b 1
cl %CF% /Fo:out\setup.obj /Fe:out\VintageSetup.exe src\setup.c out\setup.res /link %LF% %LIBS% || exit /b 1
powershell -NoProfile -ExecutionPolicy Bypass -File oldwin.ps1 out\VintageSetup.exe 5 0 || exit /b 1
> out\lite.rc echo 1 ICON "..\\src\\app.ico"
rc /nologo /fo out\lite.res out\lite.rc || exit /b 1
cl %CF% /Fo:out\lite.obj /Fe:out\VintageLite.exe src\lite.c out\lite.res /link %LF% kernel32.lib user32.lib gdi32.lib advapi32.lib shell32.lib ole32.lib || exit /b 1
powershell -NoProfile -ExecutionPolicy Bypass -File oldwin.ps1 out\VintageLite.exe 4 0 || exit /b 1
echo Built out\VintageSetup.exe
