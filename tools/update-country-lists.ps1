<#
.SYNOPSIS
    刷新内置的国家/地区网段列表（默认中国、香港、澳门、台湾）。

.DESCRIPTION
    从 APNIC 官方 delegated 统计文件中提取指定国家/地区的 IPv4/IPv6 分配，
    转换成一行一个 CIDR，写入 src/main/resources/country/<代码>.txt 并重建 index.txt。

    数据来源：https://ftp.apnic.net/stats/apnic/delegated-apnic-latest
    这是 APNIC 的权威分配列表，每天更新。

.NOTES
    转换逻辑内联实现，避免 PowerShell 函数调用开销（内联后全程约 5 秒）。

.EXAMPLE
    pwsh -File tools/update-country-lists.ps1
#>
param(
    [string]$Destination = (Join-Path $PSScriptRoot '..\src\main\resources\country'),
    [string]$SourceUrl = 'https://ftp.apnic.net/stats/apnic/delegated-apnic-latest',
    [string[]]$Countries = @('CN', 'HK', 'MO', 'TW')
)

$ErrorActionPreference = 'Stop'
$utf8 = New-Object System.Text.UTF8Encoding($false)
$destination = (Resolve-Path -LiteralPath (New-Item -ItemType Directory -Force -Path $Destination)).Path

Write-Host '正在下载 APNIC 分配数据'
$temp = Join-Path $env:TEMP 'delegated-apnic-latest.txt'
Invoke-WebRequest -Uri $SourceUrl -OutFile $temp -UseBasicParsing -TimeoutSec 180
$rows = Get-Content $temp | Where-Object { $_ -like 'apnic|*' }

$stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
foreach ($code in $Countries) {
    $list = New-Object System.Collections.Generic.List[string]
    foreach ($row in $rows) {
        $parts = $row -split '\|'
        if ($parts.Count -lt 7 -or $parts[1] -ne $code) { continue }
        if ($parts[6] -ne 'allocated' -and $parts[6] -ne 'assigned') { continue }

        if ($parts[2] -eq 'ipv6') {
            $list.Add($parts[3] + '/' + $parts[4])
            continue
        }
        if ($parts[2] -ne 'ipv4') { continue }

        $bytes = [System.Net.IPAddress]::Parse($parts[3]).GetAddressBytes()
        [uint64]$current = ([uint64]$bytes[0] -shl 24) -bor ([uint64]$bytes[1] -shl 16) -bor ([uint64]$bytes[2] -shl 8) -bor [uint64]$bytes[3]
        [uint64]$remaining = [uint64]$parts[4]
        while ($remaining -gt 0) {
            [uint64]$alignment = 1
            if ($current -eq 0) {
                $alignment = [uint64]4294967296
            } else {
                [uint64]$probe = $current
                while (($probe -band 1) -eq 0) { $alignment *= 2; $probe = $probe -shr 1 }
            }
            [uint64]$size = 1
            while (($size * 2) -le $remaining -and ($size * 2) -le $alignment) { $size *= 2 }
            [int]$prefix = 32
            [uint64]$probe = $size
            while ($probe -gt 1) { $probe = $probe -shr 1; $prefix-- }
            $list.Add(("{0}.{1}.{2}.{3}/{4}" -f (($current -shr 24) -band 255),
                (($current -shr 16) -band 255), (($current -shr 8) -band 255), ($current -band 255), $prefix))
            $current += $size
            $remaining -= $size
        }
    }
    [System.IO.File]::WriteAllLines((Join-Path $destination ($code + '.txt')), $list, $utf8)
    Write-Host ("{0}: {1} 条" -f $code, $list.Count)
}

$existing = Get-ChildItem $destination -Filter *.txt |
    Where-Object { $_.Name -ne 'index.txt' } | Sort-Object Name | ForEach-Object { $_.BaseName }
$index = @(
    '# 内置国家/地区网段列表。',
    '# 由 tools/update-country-lists.ps1 从 APNIC 官方分配数据生成。',
    '# 每行一个两位国家/地区代码：<代码>.txt 必须与本文件同级。'
) + $existing
[System.IO.File]::WriteAllLines((Join-Path $destination 'index.txt'), $index, $utf8)

$total = (Get-ChildItem $destination -Filter *.txt | Measure-Object Length -Sum).Sum
Write-Host ("完成：{0} 个地区，{1:N1} KB，用时 {2:N1} 秒" -f $existing.Count, ($total / 1KB), $stopwatch.Elapsed.TotalSeconds)