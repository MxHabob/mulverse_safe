#requires -RunAsAdministrator
$ErrorActionPreference = "Stop"

$installDirectory = Join-Path $env:ProgramFiles "Safe\API"
$serviceExecutable = Join-Path $installDirectory "safe-api-service.exe"
$serviceName = "SafeApi"

$existingService = Get-Service -Name $serviceName -ErrorAction SilentlyContinue
if ($null -ne $existingService) {
  if ($existingService.Status -ne "Stopped") {
    & $serviceExecutable stop
    if ($LASTEXITCODE -ne 0) {
      throw "Could not stop the Safe API service."
    }
  }
  & $serviceExecutable uninstall
  if ($LASTEXITCODE -ne 0) {
    throw "Could not remove the Safe API service registration."
  }
}

foreach ($file in @(
  "safe-server.exe",
  "safe-api-service.exe",
  "safe-api-service.xml",
  "VERSION"
)) {
  $path = Join-Path $installDirectory $file
  if (Test-Path -LiteralPath $path) {
    Remove-Item -LiteralPath $path
  }
}

if ((Test-Path -LiteralPath $installDirectory) -and
    -not (Get-ChildItem -LiteralPath $installDirectory -Force)) {
  Remove-Item -LiteralPath $installDirectory
}

Write-Output "Safe API service and executable removed."
Write-Output "Configuration, logs, and license data were preserved in $env:ProgramData\Safe."
