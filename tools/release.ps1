<#
.SYNOPSIS
    按规范发版：改版本号 → 构建 → 提交 → 打标签 → 推送 → 创建 GitHub Release。

.DESCRIPTION
    本项目约定：版本号只在发布时变更（语义化版本）。日常提交不要改 pom 的版本号，
    这个脚本把整套流程串起来，避免忘记改版本或忘记打标签。

    发布时才由本脚本改写 pom.xml；plugin.yml 与 jar 文件名都引用 ${project.version}，
    所以只需要改一处。

.PARAMETER Version
    新版本号，形如 1.2.3。

.PARAMETER NotesFile
    Release 说明文件；不传则自动用最近一次提交信息。

.PARAMETER SkipBuild
    跳过 mvn package（适用于只改文档的场景，通常不需要）。

.PARAMETER NoRelease
    只提交和打标签，不创建 GitHub Release。

.EXAMPLE
    pwsh -File tools/release.ps1 -Version 1.1.0

.EXAMPLE
    pwsh -File tools/release.ps1 -Version 1.0.1 -NotesFile notes.md
#>
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$NotesFile,
    [switch]$SkipBuild,
    [switch]$NoRelease
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Push-Location $root
try {
    if ($Version -notmatch '^\d+\.\d+\.\d+$') {
        throw "版本号必须形如 1.2.3，收到：$Version"
    }

    $pomPath = Join-Path $root 'pom.xml'
    $pom = [System.IO.File]::ReadAllText($pomPath, [System.Text.Encoding]::UTF8)
    $pattern = '(?s)(<artifactId>simpmc-ipcheck</artifactId>\s*<version>)([^<]+)(</version>)'
    $match = [regex]::Match($pom, $pattern)
    if (-not $match.Success) {
        throw '未能从 pom.xml 读取当前版本号'
    }
    $current = $match.Groups[2].Value
    $existingTag = git tag -l "v$Version"
    if ($existingTag -or (git ls-remote --tags origin "refs/tags/v$Version")) {
        throw "标签 v$Version 已存在，不能重复发布"
    }

    if ($current -eq $Version) {
        # 版本号已在 pom 中（例如上一次发布被撤回），且没有同名标签，可以直接发布
        Write-Host "版本 $Version 尚未发布，直接发布"
    } else {
        Write-Host "版本：$current -> $Version"
        $pom = [regex]::Replace($pom, $pattern, { param($m) $m.Groups[1].Value + $Version + $m.Groups[3].Value })
        [System.IO.File]::WriteAllText($pomPath, $pom, (New-Object System.Text.UTF8Encoding($false)))
    }

    if (-not $SkipBuild) {
        Write-Host '构建中（mvn package）'
        & mvn -o -B -q package '-DskipTests' '-Duser.language=en' '-Duser.country=US'
        if ($LASTEXITCODE -ne 0) { throw '构建失败，已中止发版' }
    }

    git add -A
    git commit -q -m "release v$Version"
    git tag "v$Version"
    git push -q origin main
    git push -q origin "v$Version"

    if (-not $NoRelease) {
        $jar = Join-Path $root "target/SimpMC-IPCheck-$Version.jar"
        if (-not (Test-Path $jar)) {
            throw "找不到构建产物：$jar"
        }
        if (-not $NotesFile) {
            $NotesFile = Join-Path $env:TEMP "ipcheck-notes-$Version.md"
            $log = git log --oneline -5
            $body = "## v$Version`n`n" + (($log | ForEach-Object { "- $_" }) -join "`n")
            [System.IO.File]::WriteAllText($NotesFile, $body, (New-Object System.Text.UTF8Encoding($false)))
        }
        & gh release create "v$Version" $jar --title "SimpMC-IPCheck v$Version" --notes-file $NotesFile --latest
        if ($LASTEXITCODE -ne 0) { throw '创建 GitHub Release 失败' }
    }

    Write-Host "完成：v$Version 已发布"
} finally {
    Pop-Location
}
