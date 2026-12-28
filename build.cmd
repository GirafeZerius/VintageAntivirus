@echo off
rem Builds VintageLite.exe for Windows 95 and 98 with VS 2022 Build Tools.
setlocal
cd /d "%~dp0"
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat" x86 >nul || exit /b 1
if not exist out mkdir out
> out\lite.rc echo 1 ICON "..\\src\\app.ico"
rc /nologo /fo out\lite.res out\lite.rc || exit /b 1
cl /nologo /arch:IA32 /W3 /O1 /GS- /Gs9999999 /Oi- /Zl /Fo:out\lite.obj /Fe:out\VintageLite.exe src\lite.c out\lite.res /link /NODEFAULTLIB /ENTRY:Entry /SUBSYSTEM:WINDOWS /MANIFEST:NO /STACK:524288,524288 kernel32.lib user32.lib gdi32.lib advapi32.lib shell32.lib ole32.lib || exit /b 1
powershell -NoProfile -ExecutionPolicy Bypass -File oldwin.ps1 out\VintageLite.exe 4 0 || exit /b 1
echo Built out\VintageLite.exe
