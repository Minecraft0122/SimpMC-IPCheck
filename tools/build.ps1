<#
.SYNOPSIS
    Builds the plugin, optionally refreshing the bundled CIDR snapshot first.

.DESCRIPTION
    Runs tools/update-datacenter-lists.ps1 (network) and then `mvn package`.
    A failed data refresh is only a warning: the committed snapshot is still
    packaged, so an offline build keeps working.

.EXAMPLE
    pwsh -File tools/build.ps1

.EXAMPLE
    # skip the refresh, fully offline build
    pwsh -File tools/build.ps1 -SkipData -Offline
#>
param(
    [switch]$SkipData,
    [switch]$Offline,
    [string[]]$MavenArgs = @()
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {
    if (-not $SkipData) {
        try {
            & (Join-Path $PSScriptRoot 'update-datacenter-lists.ps1')
        } catch {
            Write-Warning ("数据刷新失败，使用现有快照继续打包：{0}" -f $_.Exception.Message)
        }
    }

    $arguments = @()
    if ($Offline) { $arguments += '-o' }
    $arguments += $MavenArgs
    $arguments += 'package'
    & mvn @arguments
    exit $LASTEXITCODE
} finally {
    Pop-Location
}