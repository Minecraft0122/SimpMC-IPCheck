<#
.SYNOPSIS
    刷新内置的全球国家/地区网段库（覆盖全部 RIR 分配）。

.DESCRIPTION
    从五大 RIR 的官方 delegated 统计文件中提取全部国家/地区的 IPv4/IPv6 分配，
    转换成一行一条 `<CIDR> <国家代码>`，gzip 压缩后写入
    src/main/resources/country/all.txt.gz。

    数据来源：
      APNIC   https://ftp.apnic.net/stats/apnic/delegated-apnic-latest
      ARIN    https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest
      RIPE    https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest
      LACNIC  https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-latest
      AFRINIC https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-latest

    全量约 34 万条网段，压缩后约 1.1 MB。

.EXAMPLE
    pwsh -File tools/update-country-lists.ps1
#>
param(
    [string]$Destination = (Join-Path $PSScriptRoot '..\src\main\resources\country')
)

$ErrorActionPreference = 'Stop'
$utf8 = New-Object System.Text.UTF8Encoding($false)
$destination = (Resolve-Path -LiteralPath (New-Item -ItemType Directory -Force -Path $Destination)).Path

$sources = @{
    apnic   = 'https://ftp.apnic.net/stats/apnic/delegated-apnic-latest'
    afrinic = 'https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-latest'
    arin    = 'https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest'
    lacnic  = 'https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-latest'
    ripe    = 'https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-latest'
}

$tmp = Join-Path $env:TEMP 'ipcheck-rir-stats'
New-Item -ItemType Directory -Force $tmp | Out-Null
foreach ($name in $sources.Keys) {
    Write-Host ("下载 {0}" -f $name)
    Invoke-WebRequest -Uri $sources[$name] -OutFile (Join-Path $tmp "$name.txt") -UseBasicParsing -TimeoutSec 240
}

$map = @{}
foreach ($name in $sources.Keys) {
    foreach ($row in (Get-Content (Join-Path $tmp "$name.txt"))) {
        if ($row.StartsWith('#')) { continue }
        $p = $row -split '\|'
        if ($p.Count -lt 7 -or ($p[2] -ne 'ipv4' -and $p[2] -ne 'ipv6')) { continue }
        if ($p[6] -notin @('allocated', 'assigned')) { continue }
        $cc = $p[1]
        if (-not $cc -or $cc -eq '*') { continue }
        if (-not $map.ContainsKey($cc)) { $map[$cc] = New-Object System.Collections.Generic.HashSet[string] }

        if ($p[2] -eq 'ipv6') { [void]$map[$cc].Add($p[3] + '/' + $p[4]); continue }

        $bytes = [System.Net.IPAddress]::Parse($p[3]).GetAddressBytes()
        [uint64]$current = ([uint64]$bytes[0] -shl 24) -bor ([uint64]$bytes[1] -shl 16) -bor ([uint64]$bytes[2] -shl 8) -bor [uint64]$bytes[3]
        [uint64]$remaining = [uint64]$p[4]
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
            [void]$map[$cc].Add(("{0}.{1}.{2}.{3}/{4}" -f (($current -shr 24) -band 255),
                (($current -shr 16) -band 255), (($current -shr 8) -band 255), ($current -band 255), $prefix))
            $current += $size
            $remaining -= $size
        }
    }
}

$lines = New-Object System.Collections.Generic.List[string]
foreach ($cc in $map.Keys) { foreach ($cidr in $map[$cc]) { $lines.Add("$cidr $cc") } }

$out = Join-Path $destination 'all.txt.gz'
$fs = [System.IO.File]::Create($out)
$gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionLevel]::Optimal)
$writer = New-Object System.IO.StreamWriter($gz, $utf8)
foreach ($line in $lines) { $writer.WriteLine($line) }
$writer.Close(); $gz.Close(); $fs.Close()

Write-Host ("完成：{0} 个国家/地区，{1} 条网段，{2:N0} KB（gzip）" -f
    $map.Count, $lines.Count, ((Get-Item $out).Length / 1KB))