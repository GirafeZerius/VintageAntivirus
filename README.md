# Vintage Antivirus Lite

The Windows 95 and 98 version of [Vintage Antivirus](../../tree/main). It works fully offline.

**This is a hobby project.** The signature list is empty: out of the box it detects the EICAR test file
and flags `autorun.inf`. Do not rely on it to protect a computer.

## Features

- Scans a folder or drive, matching files by SHA-256
- Lists startup entries from the registry
- Quarantines a file, or restores everything

There is no real-time protection and there are no updates.

## Using it

Copy `VintageLite.exe` and `signatures.txt` into the same folder and run the program.
Add one SHA-256 hash per line to `signatures.txt`.

## Building

With Visual Studio 2022 Build Tools (C++ x86) and a Windows SDK, run `build.cmd`.

It has not yet been tested on a real Windows 95 or 98 machine.
