#requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

$packageDirectory = $PSScriptRoot
$installDirectory = Join-Path $env:ProgramFiles "Safe\API"
$dataDirectory = Join-Path $env:ProgramData "Safe"
$licenseDirectory = Join-Path $dataDirectory "license"
$logsDirectory = Join-Path $dataDirectory "logs"
$configPath = Join-Path $dataDirectory "server.json"
$serviceExecutable = Join-Path $installDirectory "safe-api-service.exe"
$serviceName = "SafeApi"

foreach ($file in @(
  "safe-server.exe",
  "safe-api-service.exe",
  "safe-api-service.xml",
  "VERSION"
)) {
  if (-not (Test-Path -LiteralPath (Join-Path $packageDirectory $file) -PathType Leaf)) {
    throw "Required package file is missing: $file"
  }
}

New-Item -ItemType Directory -Force -Path $installDirectory, $dataDirectory, $licenseDirectory, $logsDirectory | Out-Null

$existingService = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($null -ne $existingService) {
  if ($existingService.Status -ne "Stopped") {
    & $serviceExecutable stop
    if ($LASTEXITCODE -ne 0) {
      throw "Could not stop the existing Safe API service."
    }
  }
  & $serviceExecutable uninstall
  if ($LASTEXITCODE -ne 0) {
    throw "Could not remove the existing Safe API service registration."
  }
}

Copy-Item -LiteralPath (Join-Path $packageDirectory "safe-server.exe") -Destination $installDirectory -Force
Copy-Item -LiteralPath (Join-Path $packageDirectory "safe-api-service.exe") -Destination $installDirectory -Force
Copy-Item -LiteralPath (Join-Path $packageDirectory "safe-api-service.xml") -Destination $installDirectory -Force
Copy-Item -LiteralPath (Join-Path $packageDirectory "VERSION") -Destination $installDirectory -Force

& icacls.exe $dataDirectory /inheritance:r /grant:r `
  "NT AUTHORITY\SYSTEM:(OI)(CI)F" `
  "BUILTIN\Administrators:(OI)(CI)F" `
  "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)M"
if ($LASTEXITCODE -ne 0) {
  throw "Could not secure the Safe data directory permissions."
}

& icacls.exe $licenseDirectory /grant:r "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)M"
if ($LASTEXITCODE -ne 0) {
  throw "Could not grant the Safe service access to its license data directory."
}

& icacls.exe $logsDirectory /grant:r "NT AUTHORITY\LOCAL SERVICE:(OI)(CI)M"
if ($LASTEXITCODE -ne 0) {
  throw "Could not grant the Safe service access to its log directory."
}

& $serviceExecutable install
if ($LASTEXITCODE -ne 0) {
  throw "Could not register the Safe API service."
}

$version = (Get-Content -LiteralPath (Join-Path $installDirectory "VERSION") -Raw).Trim()
Write-Output "Safe API $version installed."
Write-Output "The API creates $configPath on first start if it is missing."
Write-Output "Set database_url in that file before starting the API again."
Write-Output "After the database schema and migrations are ready, start the service with:"
Write-Output "  Start-Service -Name $serviceName"
