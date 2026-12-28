# <img src="src/app.ico" width="32" alt=""> Vintage Antivirus

A small antivirus for Windows XP and older, written in C against the Win32 API with no runtime libraries.

![The dashboard](docs/dashboard.png)

*Screenshot taken on a modern Windows PC.*

**This is a hobby project.** The signature list is empty: out of the box it detects the EICAR test file
and flags `autorun.inf`. Do not rely on it to protect a computer.

## Features

- **Scanning:** quick scan of your profile, or any folder or drive. Matches files by SHA-256.
- **Real-time monitor:** watches fixed drives and quarantines matches as files are written.
  It cannot block a file before it runs.
- **Quarantine:** files are scrambled so they cannot run, and can be restored.
- **Startup check:** lists Run keys, Startup folders and Winlogon values, and marks unusual ones.
- **XP hardening:** turns off AutoRun, Remote Desktop, Remote Assistance and risky services, with Undo.
  Warns if the Conficker patch (KB958644) is missing.
- **Security Center:** registers as an antivirus on XP SP2 and later.
- **Comodo:** shows whether Comodo Firewall is running and opens it.
- **Setup wizard:** with a repair mode for existing installs.

## Using it

1. Run `VintageSetup.exe` as an administrator and follow the wizard.
2. The dashboard opens. Closing the window leaves protection running in the tray.
3. To remove it, use Add/Remove Programs, then delete the program folder.

On 95 and 98, copy `VintageLite.exe` and `signatures.txt` into the same folder and run it.

## Project layout

| Path | What it is |
|---|---|
| `src/main.c` and `src/scanner.h`, `startup.h`, `quarantine.h`, `monitor.h`, `dashboard.h` | main program |
| `src/system.h` | Security Center, Comodo, hardening |
| `src/update.h` | signed updates |
| `src/setup.c`, `wizard.rc` | installer |
| `src/lite.c` | 95/98 version |

## Versions

| Windows | Program | Features |
|---|---|---|
| XP | `VintageSetup.exe` | scanner, real-time monitor, quarantine, startup check, hardening, Security Center, updates |
| 2000 | `VintageSetup.exe` | the same, without Security Center |
| 95, 98 | `VintageLite.exe` | offline scanner, startup list, quarantine |

It has not yet been verified on real 95, 98 or 2000 machines.

## Building

Needs Visual Studio 2022 Build Tools (C++ x86) and a Windows SDK. Then run:

    build.cmd

The programs are written to `out\`.

## Signatures

Add one SHA-256 hash per line to `signatures.txt`.

## Online updates (optional)

1. Copy `src/config.example.h` to `src/config.h` and set your update address.
2. Copy `publish.local.example.ps1` to `publish.local.ps1` and set your server.
3. Run `publish.ps1`. It creates a signing key in your user folder. Keep it private and back it up.
4. Build and distribute after that first run, so the program contains your public key.

Updates are RSA-signed, so a tampered server or network cannot make the program run other code.

## Voice (optional)

Setup can download Microsoft's TruVoice speech engine from the Internet Archive. It is not included here.

## Testing

Builds and basic checks were done on a modern Windows PC. It has not been verified on real
95, 98, 2000 or XP systems, so expect bugs and please report them.
