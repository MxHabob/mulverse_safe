#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Install','Update','Remove')][string] $Action,
    [string] $Binary,
    [string] $Config,
    [ValidatePattern('^[0-9A-Fa-f]{64}$')][string] $Sha256,
    [switch] $EnableEnforcement
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$name = 'MulverseSafeAgent'
$directory = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'Mulverse Safe Agent'
$exe = Join-Path $directory 'safe-agent.exe'
$settings = Join-Path $directory 'agent.json'
$cmd = '"' + $exe + '" --service'
$service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'"
if ($service -and $service.PathName -ne $cmd) { throw 'Service path does not match this installation.' }
if ((Test-Path -LiteralPath $directory) -and
    ((Get-Item -Force -LiteralPath $directory).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'A reparse point cannot be an agent directory.'
}
if ($Action -eq 'Install' -and ($service -or (Test-Path -LiteralPath $directory))) {
    throw 'Installation already exists. Check the directory or use Update.'
}
if ($Action -ne 'Install' -and -not $service) { throw 'Service not installed.' }
if ($Action -eq 'Remove') {
    Stop-Service -Name $name -ErrorAction Stop
    & "$env:SystemRoot\System32\sc.exe" delete $name
    if ($LASTEXITCODE -ne 0) { throw 'Could not unregister the service.' }
    foreach ($path in @($exe,$settings)) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
    }
    if (-not (Get-ChildItem -LiteralPath $directory -Force)) { Remove-Item -LiteralPath $directory }
    return
}
if (-not $Binary -or -not $Config -or -not $Sha256) { throw 'Supply Binary, Config and the approved binary Sha256.' }
if ($Action -eq 'Install') {
    New-Item -Path $directory -ItemType Directory -ErrorAction Stop | Out-Null
}
# Keep secrets and executables writable only by SYSTEM and local administrators.
$acl = New-Object System.Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true,$false)
foreach ($sid in @('S-1-5-18','S-1-5-32-544')) {
    $identity = [System.Security.Principal.SecurityIdentifier]::new($sid)
    $rule = [System.Security.AccessControl.FileSystemAccessRule]::new($identity,'FullControl','ContainerInherit, ObjectInherit','None','Allow')
    $acl.AddAccessRule($rule)
}
Set-Acl -LiteralPath $directory -AclObject $acl
$staged = Join-Path $directory 'staged.exe'
$proposed = Join-Path $directory 'proposed.json'
$backup = Join-Path $directory 'previous.exe'
$backupSettings = Join-Path $directory 'previous.json'
foreach ($path in @($exe,$settings,$staged,$proposed,$backup,$backupSettings)) {
    if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Unexpected reparse point in agent installation.'
    }
}
if ((Test-Path -LiteralPath $backup) -or (Test-Path -LiteralPath $backupSettings)) { throw 'Previous recovery files exist. Review them first.' }
$registered = $false
$stopped = $false
try {
    Copy-Item -LiteralPath $Binary -Destination $staged -Force
    if ((Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash -ne $Sha256) { throw 'Binary checksum mismatch.' }
    Copy-Item -LiteralPath $Config -Destination $proposed -Force
    $json = Get-Content -LiteralPath $proposed -Raw -Encoding UTF8 | ConvertFrom-Json
    $enabled = $json.PSObject.Properties['enforce'] -and $json.enforce -eq $true
    if ($enabled -and -not $EnableEnforcement) { throw 'Live mode requires the explicit EnableEnforcement switch.' }
    & $staged --check-config $proposed
    if ($LASTEXITCODE -ne 0) { throw 'Invalid agent configuration.' }
    if ($Action -eq 'Update') {
        Stop-Service -Name $name -ErrorAction Stop
        $stopped = $true
        Move-Item -LiteralPath $exe -Destination $backup
        Move-Item -LiteralPath $settings -Destination $backupSettings
    }
    Move-Item -LiteralPath $staged -Destination $exe
    Move-Item -LiteralPath $proposed -Destination $settings
    if ($Action -eq 'Install') {
        New-Service -Name $name -DisplayName 'Mulverse Safe Agent' -BinaryPathName $cmd -DependsOn BFE -StartupType Automatic | Out-Null
        $registered = $true
    }
    Start-Service -Name $name -ErrorAction Stop
    (Get-Service -Name $name).WaitForStatus('Running',[TimeSpan]::FromSeconds(20))
} catch {
    if ($registered) {
        Stop-Service -Name $name -ErrorAction SilentlyContinue
        & "$env:SystemRoot\System32\sc.exe" delete $name
        if ($LASTEXITCODE -ne 0) { throw 'Service rollback failed. Keep the installation for manual recovery.' }
    }
    if ($stopped) {
        Stop-Service -Name $name -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $backup) { Move-Item -LiteralPath $backup -Destination $exe -Force }
        if (Test-Path -LiteralPath $backupSettings) { Move-Item -LiteralPath $backupSettings -Destination $settings -Force }
        Start-Service -Name $name
    } elseif ($Action -eq 'Install') {
        Remove-Item -LiteralPath $exe,$settings -Force -ErrorAction SilentlyContinue
    }
    throw
} finally {
    Remove-Item -LiteralPath $staged,$proposed -Force -ErrorAction SilentlyContinue
    if ($Action -eq 'Install' -and -not (Get-ChildItem -LiteralPath $directory -Force)) { Remove-Item -LiteralPath $directory }
}
Remove-Item -LiteralPath $backup,$backupSettings -Force -ErrorAction SilentlyContinue
Get-Service -Name $name
