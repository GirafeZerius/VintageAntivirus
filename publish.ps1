# Builds Vintage Antivirus and publishes a signed update to the VPS.
#   .\publish.ps1            send new definitions (signatures.txt) and the current program
#   .\publish.ps1 -Program   first raise the build number, so installed copies replace vintage.exe
param([switch]$Program)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
if (-not (Test-Path publish.local.ps1)) { throw 'Copy publish.local.example.ps1 to publish.local.ps1 and fill it in.' }
. .\publish.local.ps1   # sets $server, $sshKey and $webRoot
$ssh = @('-i', $sshKey, '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes')
$keyFile = "$env:USERPROFILE\.ssh\vintage_update_key.xml"

$csp = New-Object Security.Cryptography.CspParameters 24
$rsa = New-Object Security.Cryptography.RSACryptoServiceProvider 2048, $csp
$rsa.PersistKeyInCsp = $false
if (Test-Path $keyFile) { $rsa.FromXmlString([IO.File]::ReadAllText($keyFile)) }
elseif ((Test-Path src\pubkey.h) -and (Get-Content src\pubkey.h -Raw) -match '0x') { throw "The signing key $keyFile is missing. Restore it from your backup." }
else { [IO.File]::WriteAllText($keyFile, $rsa.ToXmlString($true)) }
$blob = ($rsa.ExportCspBlob($false) | ForEach-Object { '0x{0:x2}' -f $_ }) -join ','
Set-Content src\pubkey.h "static const BYTE PUBKEY[] = {$blob};" -Encoding ascii

$build = 1
if (Test-Path src\version.h) { $build = [int]((Get-Content src\version.h -Raw) -replace '\D') }
if ($Program) { $build++ }
Set-Content src\version.h "#define BUILD $build" -Encoding ascii

cmd /c .\build.cmd
if ($LASTEXITCODE) { throw 'Build failed.' }

$serial = [int][double]::Parse((Get-Date -UFormat %s))
$exe = (Get-FileHash out\vintage.exe).Hash.ToLower()
$sigs = (Get-FileHash signatures.txt).Hash.ToLower()
$bytes = [Text.Encoding]::ASCII.GetBytes("$serial $build $exe $sigs")
[IO.File]::WriteAllBytes("$PSScriptRoot\out\manifest.txt", $bytes)
$sig = $rsa.SignData($bytes, 'SHA256')
[Array]::Reverse($sig)   # CryptoAPI wants little-endian
[IO.File]::WriteAllBytes("$PSScriptRoot\out\manifest.sig", $sig)

# Upload under temporary names, then swap in; the manifest goes last.
ssh @ssh $server "mkdir -p $webRoot $webRoot.tmp"
scp @ssh out\vintage.exe signatures.txt out\manifest.txt out\manifest.sig "${server}:$webRoot.tmp/"
if ($LASTEXITCODE) { throw 'Upload failed.' }
ssh @ssh $server "cd $webRoot.tmp && chmod 644 * && mv vintage.exe signatures.txt manifest.sig $webRoot/ && mv manifest.txt $webRoot/ && rmdir $webRoot.tmp"
if ($LASTEXITCODE) { throw 'Publishing failed.' }
"Published build $build."
