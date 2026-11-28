#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Executable,
    [Parameter(Mandatory = $true)][uri]$ConsoleUrl,
    [Parameter(Mandatory = $true)][string]$SigningPublicKey,
    [Parameter(Mandatory = $true)][string]$SigningKeyId,
    [Parameter(Mandatory = $true)][string]$OwnerSid,
    [string]$ExpectedSha256,
    [switch]$AllowUnsignedDevelopment
)

$ErrorActionPreference = "Stop"
if ($ConsoleUrl.Scheme -ne "https" -or $ConsoleUrl.UserInfo -or $ConsoleUrl.Query -or $ConsoleUrl.Fragment) {
    throw "ConsoleUrl must be an HTTPS URL without credentials, query, or fragment."
}
if (-not (Test-Path -LiteralPath $Executable -PathType Leaf)) { throw "Service executable is missing." }
$source = Get-Item -LiteralPath $Executable
if ($source.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw "Executable cannot be a reparse point." }
if (-not $AllowUnsignedDevelopment -and $ExpectedSha256 -notmatch '^[A-Fa-f0-9]{64}$') {
    throw "Production installation requires the SHA256 from a trusted signed release manifest."
}
$owner = [System.Security.Principal.SecurityIdentifier]::new($OwnerSid)
if ($owner.Value -eq "S-1-5-18") { throw "OwnerSid must identify the intended desktop user, not SYSTEM." }
if ($SigningPublicKey -notmatch '^[A-Za-z0-9+/]{43}=$') { throw "SigningPublicKey must be a base64 Ed25519 public key." }
if ([Convert]::FromBase64String($SigningPublicKey).Length -ne 32) { throw "Invalid signing public key." }
if ($SigningKeyId -notmatch '^[A-Za-z0-9_-]{1,128}$') { throw "Invalid signing key ID." }
if (Get-Service -Name "LinkletConnectService" -ErrorAction SilentlyContinue) {
    throw "LinkletConnectService already exists. Use an explicit validated upgrade, not an overwrite."
}
if (Get-Service -Name 'WireGuardTunnel$LinkletConnect' -ErrorAction SilentlyContinue) {
    throw "The LinkletConnect tunnel name is already in use; no existing tunnel will be modified."
}

function Protect-Directory([string]$Path, [switch]$PublicIpc) {
    $parent = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw "Expected installation parent is missing." }
    if (Test-Path -LiteralPath $Path) {
        $item = Get-Item -LiteralPath $Path
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw "Reparse points are forbidden." }
    } else {
        New-Item -ItemType Directory -Path $Path | Out-Null
    }
    $grants = @("*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F")
    if ($PublicIpc) { $grants += "*$($owner.Value):(OI)(CI)RX" }
    & "$env:SystemRoot\System32\icacls.exe" $Path /inheritance:r /grant:r @grants | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Unable to protect installation directory." }
    & "$env:SystemRoot\System32\icacls.exe" $Path /setowner "*S-1-5-18" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Unable to assign SYSTEM ownership." }
}

$programData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
if (-not (Test-Path -LiteralPath $programData -PathType Container)) { throw "ProgramData is unavailable." }
$root = Join-Path $programData "Linklet"
if (Test-Path -LiteralPath $root) { throw "The Linklet installation directory already exists; use an explicit validated upgrade/recovery." }
Protect-Directory $root -PublicIpc
$bin = Join-Path $root "Bin"
$state = Join-Path $root "Connect"
$ipcRoot = Join-Path $root "IPC"
Protect-Directory $bin
Protect-Directory $state
# Intended users need traversal to their own IPC subdirectory, but never write access.
Protect-Directory $ipcRoot -PublicIpc
$ipc = Join-Path $ipcRoot $owner.Value
Protect-Directory $ipc -PublicIpc
$destination = Join-Path $bin "linklet-connect-service.exe"
Copy-Item -LiteralPath $source.FullName -Destination $destination -ErrorAction Stop
& "$env:SystemRoot\System32\icacls.exe" $destination /setowner "*S-1-5-18" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Unable to protect the installed service executable." }
if (-not $AllowUnsignedDevelopment) {
    if ((Get-AuthenticodeSignature -LiteralPath $destination).Status -ne "Valid") { throw "The installed artifact is not signed." }
    if ((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -ne $ExpectedSha256) { throw "Installed artifact does not match the trusted release digest." }
}
$publicKeyFile = Join-Path $state "console-plan-public-key.b64"
[System.IO.File]::WriteAllText($publicKeyFile, $SigningPublicKey + "`n", [System.Text.UTF8Encoding]::new($false))
& "$env:SystemRoot\System32\icacls.exe" $publicKeyFile /setowner "*S-1-5-18" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Unable to protect the Console signing trust file." }
$tokenFile = Join-Path $ipc "ipc.token"

function Quote-Argument([string]$Value) {
    if ($Value -match '["\r\n]') { throw "Invalid service argument." }
    return '"' + $Value + '"'
}
$arguments = @(
    $destination, "service", "--enable-native", "--server-url", $ConsoleUrl.AbsoluteUri,
    "--signing-public-key-file", $publicKeyFile, "--signing-key-id", $SigningKeyId,
    "--state-dir", $state, "--ipc-token-file", $tokenFile, "--owner", $owner.Value
)
$binaryPath = ($arguments | ForEach-Object { Quote-Argument $_ }) -join " "
& "$env:SystemRoot\System32\sc.exe" create LinkletConnectService binPath= $binaryPath start= auto obj= LocalSystem DisplayName= "Linklet Connect Background Service" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Service registration failed." }
Start-Service -Name "LinkletConnectService"
"Linklet Connect service installed. Configure the unprivileged GUI with LINKLET_IPC_TOKEN_FILE=$tokenFile. No profile is activated by installation."
