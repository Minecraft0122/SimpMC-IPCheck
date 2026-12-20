<#
.SYNOPSIS
    Refreshes the bundled datacenter/proxy CIDR snapshot.

.DESCRIPTION
    Downloads every provider directory published by
    rezmoss/cloud-provider-ip-addresses (CC0-1.0, rebuilt daily), plus the
    Cloudflare edge and JD Cloud ranges from Cloudflare's public API, into
    src/main/resources/datacenter and rewrites index.txt.

    The provider list is discovered from the GitHub contents API, so new
    providers are picked up automatically. A provider that fails to download is
    reported and its previous file is kept.

.EXAMPLE
    pwsh -File tools/update-datacenter-lists.ps1

.EXAMPLE
    # write straight into a running server's plugin folder
    pwsh -File tools/update-datacenter-lists.ps1 -Destination 'D:\server\plugins\SimpMC-IPCheck\datacenter'
#>
param(
    [string]$Destination = (Join-Path $PSScriptRoot '..\src\main\resources\datacenter'),
    [string]$BaseUrl = 'https://raw.githubusercontent.com/rezmoss/cloud-provider-ip-addresses/main',
    [string]$ListingUrl = 'https://api.github.com/repos/rezmoss/cloud-provider-ip-addresses/contents/'
)

$ErrorActionPreference = 'Stop'
$utf8 = New-Object System.Text.UTF8Encoding($false)
$destination = (Resolve-Path -LiteralPath (New-Item -ItemType Directory -Force -Path $Destination)).Path

Write-Host 'discovering providers'
$listing = Invoke-RestMethod -Uri $ListingUrl -Headers @{ 'User-Agent' = 'SimpMC-IPCheck' } -TimeoutSec 60
$providers = @($listing |
    Where-Object { $_.type -eq 'dir' -and $_.name -notin @('.github', 'all_providers', 'changes') } |
    ForEach-Object { $_.name } |
    Sort-Object)
if ($providers.Count -eq 0) {
    throw 'the upstream listing returned no provider directories'
}
Write-Host ("providers: {0}" -f $providers.Count)

$failed = @()
foreach ($provider in $providers) {
    $url = "$BaseUrl/$provider/${provider}_ips_merged.txt"
    try {
        $response = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 90
        [System.IO.File]::WriteAllText((Join-Path $destination "$provider.txt"), $response.Content, $utf8)
    } catch {
        Write-Warning ("failed: {0}" -f $provider)
        $failed += $provider
    }
}

# Cloudflare publishes its edge and JD Cloud China-network ranges through an API.
Write-Host 'downloading cloudflare / jdcloud'
try {
    $cloudflare = (Invoke-RestMethod -Uri 'https://api.cloudflare.com/client/v4/ips' -TimeoutSec 60).result
    [System.IO.File]::WriteAllLines((Join-Path $destination 'cloudflare.txt'),
        (@($cloudflare.ipv4_cidrs) + @($cloudflare.ipv6_cidrs)), $utf8)
    $jdcloud = (Invoke-RestMethod -Uri 'https://api.cloudflare.com/client/v4/ips?networks=jdcloud' -TimeoutSec 60).result
    [System.IO.File]::WriteAllLines((Join-Path $destination 'jdcloud.txt'), @($jdcloud.jdcloud_cidrs), $utf8)
} catch {
    Write-Warning ("failed: cloudflare/jdcloud - {0}" -f $_.Exception.Message)
    $failed += 'cloudflare'
}

# NetEase and ByteDance are not in the CC0 dataset; use their BGP announcements.
Write-Host '正在下载网易 / 字节跳动的 BGP 网段（RIPEstat）'
function Get-AnnouncedPrefixes([string]$Asn) {
    $url = "https://stat.ripe.net/data/announced-prefixes/data.json?resource=$Asn"
    $json = Invoke-RestMethod -Uri $url -TimeoutSec 120
    return @($json.data.prefixes | ForEach-Object { $_.prefix })
}
try {
    # 网易：中国大陆 45062 + 香港 137263 + 台湾 131659
    $netease = @(Get-AnnouncedPrefixes 'AS45062') +
               @(Get-AnnouncedPrefixes 'AS137263') +
               @(Get-AnnouncedPrefixes 'AS131659') |
        Sort-Object -Unique
    [System.IO.File]::WriteAllLines((Join-Path $destination 'netease.txt'), $netease, $utf8)
    $bytedance = @(Get-AnnouncedPrefixes 'AS396986') + @(Get-AnnouncedPrefixes 'AS138699') |
        Sort-Object -Unique
    [System.IO.File]::WriteAllLines((Join-Path $destination 'bytedance.txt'), $bytedance, $utf8)
} catch {
    Write-Warning ("failed: netease/bytedance - {0}" -f $_.Exception.Message)
    $failed += 'netease'
}

Write-Host '正在补充 UCloud 与 Microsoft 额外 ASN'
try {
    $ucloud = @(Get-AnnouncedPrefixes 'AS135377') + @(Get-AnnouncedPrefixes 'AS139327') |
        Sort-Object -Unique
    [System.IO.File]::WriteAllLines((Join-Path $destination 'ucloud.txt'), $ucloud, $utf8)

    # 淘宝 CDN（AS24429）
    $cdn = Get-AnnouncedPrefixes 'AS24429'
    [System.IO.File]::WriteAllLines((Join-Path $destination 'alibaba-cdn.txt'), $cdn, $utf8)

    # 金山云（59019 / 137280）
    $kingsoft = @(Get-AnnouncedPrefixes 'AS59019') + @(Get-AnnouncedPrefixes 'AS137280') |
        Sort-Object -Unique
    [System.IO.File]::WriteAllLines((Join-Path $destination 'kingsoft.txt'), $kingsoft, $utf8)

    # 长尾机房：netcup / IONOS / Strato / Hostinger / BuyVM / Zenlayer /
    # ColoCrossing / Psychz / Sharktech / IT7 / HostHatch
    $hostingAsns = @('AS197540', 'AS8560', 'AS6724', 'AS47583', 'AS53667', 'AS21859',
                     'AS36352', 'AS40676', 'AS46844', 'AS25820', 'AS63473')
    $hosting = @()
    foreach ($asn in $hostingAsns) { $hosting += Get-AnnouncedPrefixes $asn }
    [System.IO.File]::WriteAllLines((Join-Path $destination 'hosting-extra.txt'),
        ($hosting | Sort-Object -Unique), $utf8)

    # 防弹/抗投诉机房：Aeza / M247 / 靠谱云 / FlokiNET / Virmach / xTom
    $bulletproofAsns = @('AS210644', 'AS216246', 'AS9009', 'AS138915', 'AS200651', 'AS25693',
                         'AS8888', 'AS3214', 'AS9312', 'AS949', 'AS3258', 'AS4785', 'AS6233')
    $bulletproof = @()
    foreach ($asn in $bulletproofAsns) { $bulletproof += Get-AnnouncedPrefixes $asn }
    [System.IO.File]::WriteAllLines((Join-Path $destination 'bulletproof.txt'),
        ($bulletproof | Sort-Object -Unique), $utf8)

    # 腾讯全球网络（AS132591）目前可能零宣告，有宣告时并入 tencent.txt
    $tencentFile = Join-Path $destination 'tencent.txt'
    if (Test-Path $tencentFile) {
        $tencent = @(Get-Content $tencentFile | Where-Object { $_ -match '\S' })
        $tencentExtra = @(Get-AnnouncedPrefixes 'AS132591') + @(Get-AnnouncedPrefixes 'AS133478')
        if ($tencentExtra.Count -gt 0) {
            [System.IO.File]::WriteAllLines($tencentFile,
                (@($tencent + $tencentExtra) | Sort-Object -Unique), $utf8)
        }
    }

    $azureFile = Join-Path $destination 'azure.txt'
    if (Test-Path $azureFile) {
        $azure = @(Get-Content $azureFile | Where-Object { $_ -match '\S' })
        $extra = @(Get-AnnouncedPrefixes 'AS8068') +
                 @(Get-AnnouncedPrefixes 'AS8069') +
                 @(Get-AnnouncedPrefixes 'AS12076')
        [System.IO.File]::WriteAllLines($azureFile, (@($azure + $extra) | Sort-Object -Unique), $utf8)
    }
} catch {
    Write-Warning ("failed: ucloud/azure-extra - {0}" -f $_.Exception.Message)
    $failed += 'ucloud'
}

# Drop provider files that upstream no longer publishes.
Get-ChildItem $destination -Filter *.txt |
    Where-Object { $_.BaseName -ne 'index' -and $_.BaseName -notin $providers -and
                   $_.BaseName -notin @('cloudflare', 'jdcloud', 'netease', 'bytedance', 'ucloud',
                                        'alibaba-cdn', 'kingsoft', 'hosting-extra', 'bulletproof') } |
    ForEach-Object { Write-Host ("removing stale {0}" -f $_.Name); Remove-Item $_.FullName -Force }

$existing = Get-ChildItem $destination -Filter *.txt |
    Where-Object { $_.Name -ne 'index.txt' } |
    Sort-Object Name | ForEach-Object { $_.BaseName }

$index = @(
    '# Built-in datacenter / proxy range list.',
    '# Generated by tools/update-datacenter-lists.ps1 from',
    '# https://github.com/rezmoss/cloud-provider-ip-addresses (CC0-1.0),',
    '# https://api.cloudflare.com/client/v4/ips (Cloudflare + JD Cloud) and',
    '# https://stat.ripe.net (BGP announcements for NetEase / ByteDance / UCloud and extra Microsoft ASNs).',
    '# One provider per line: <name>.txt must exist next to this file.'
) + $existing

[System.IO.File]::WriteAllLines((Join-Path $destination 'index.txt'), $index, $utf8)

$total = (Get-ChildItem $destination -Filter *.txt | Measure-Object Length -Sum).Sum
Write-Host ("done: {0} providers, {1:N1} KB, {2}/{3} downloaded" -f
    $existing.Count, ($total / 1KB), ($providers.Count - $failed.Count), $providers.Count)
if ($failed.Count -gt 0) {
    Write-Warning ("kept the previous files for: {0}" -f ($failed -join ', '))
}
