# The current linker will not mark an EXE as older than XP, so set the version in the PE header afterwards.
param([string]$Path, [int]$Major, [int]$Minor)
$full = (Resolve-Path $Path).Path
$bytes = [IO.File]::ReadAllBytes($full)
$opt = [BitConverter]::ToInt32($bytes, 0x3C) + 24
foreach ($at in 40, 48) {   # operating system version, subsystem version
    $bytes[$opt + $at] = $Major; $bytes[$opt + $at + 1] = 0
    $bytes[$opt + $at + 2] = $Minor; $bytes[$opt + $at + 3] = 0
}
[IO.File]::WriteAllBytes($full, $bytes)
