<#
.SYNOPSIS
    StellaVC Trojan 兼容平面（internal/compat）与 mihomo / Nextin 内核的互操作验证。

.DESCRIPTION
    本脚本真实执行以下步骤，并把每个断言的结果打印到输出中（不伪造成功）：

      1. 确保 .tools/mihomo/mihomo.exe 存在；缺失时从 GitHub 官方 release
         （MetaCubeX/mihomo，windows-amd64 zip）下载到 .tools/mihomo/，
         并把版本号写入 .tools/mihomo/VERSION.txt。
      2. 构建 test/compat/harness（本仓库 compat 监听 + 本机 HTTP 服务 + UDP echo
         + 只读 stats 端点）和 test/compat/probe（SOCKS5 CONNECT / UDP ASSOCIATE 探针）。
      3. 以 hybrid-required 策略启动 compat 监听（只提供 X25519MLKEM768）。
      4. 生成 mihomo 配置：trojan 出站指向本机 compat 监听，sni=localhost，
         skip-cert-verify=true，udp=true；mixed-port 作为入站。
      5. 通过 mihomo 的 SOCKS5 端口访问本机 HTTP 服务，断言 HTTP 200 与响应体
         （客户端 mihomo -> trojan/TLS1.3 -> compat -> 本机 HTTP 服务）。
      6. 通过 mihomo 的 SOCKS5 UDP ASSOCIATE 访问本机 UDP echo，断言回显
         （客户端 -> mihomo -> trojan UDP ASSOCIATE -> compat -> UDP echo）。
      7. 从 harness 的 /stats 断言 TLS 协商组为 X25519MLKEM768（hybrid），
         打印协商组与握手计数。

    退出码：0 全部通过；1 失败（会输出失败原因与相关日志路径）。
    运行日志默认保留在 test/compat/.run/ 便于取证。

.PARAMETER MihomoVersion
    指定 mihomo release tag（例如 v1.19.34）。默认取 GitHub latest。
.PARAMETER SkipDownload
    只使用已有的 .tools/mihomo/mihomo.exe，不联网下载。
.PARAMETER SkipUDP
    只验证 TCP/HTTP，跳过 UDP ASSOCIATE。
.PARAMETER TimeoutSec
    等待 mihomo/socks 端口就绪的秒数。
#>
[CmdletBinding()]
param(
    [string]$MihomoVersion = "",
    [switch]$SkipDownload,
    [switch]$SkipUDP,
    [int]$TimeoutSec = 60
)

$ErrorActionPreference = 'Stop'
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$GoExe = Join-Path $RepoRoot '.tools\goroot\go\bin\go.exe'
if (Test-Path $GoExe) {
    $env:PATH = (Join-Path $RepoRoot '.tools\goroot\go\bin') + ';' + $env:PATH
} else {
    $GoExe = 'go'
}

$MihomoDir = Join-Path $RepoRoot '.tools\mihomo'
$MihomoExe = Join-Path $MihomoDir 'mihomo.exe'
$BinDir = Join-Path $RepoRoot 'test\compat\bin'
$RunDir = Join-Path $RepoRoot 'test\compat\.run'

function Write-Step([string]$Message) {
    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Get-FreeTcpPort {
    $listener = New-Object -TypeName System.Net.Sockets.TcpListener -ArgumentList ([System.Net.IPAddress]::Loopback), 0
    $listener.Start()
    try { return $listener.LocalEndpoint.Port } finally { $listener.Stop() }
}

function Wait-TcpPort([string]$TargetHost, [int]$Port, [int]$WaitSeconds) {
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    while ((Get-Date) -lt $deadline) {
        $client = New-Object System.Net.Sockets.TcpClient
        try {
            $iar = $client.BeginConnect($TargetHost, $Port, $null, $null)
            if ($iar.AsyncWaitHandle.WaitOne(300)) {
                $connected = $client.Connected
                $client.Close()
                if ($connected) { return $true }
            }
        } catch {
        } finally {
            $client.Close()
        }
        Start-Sleep -Milliseconds 200
    }
    return $false
}

function Get-RemoteSize([string]$Url) {
    $lines = & curl.exe -sS -L -I --max-time 60 $Url 2>$null
    $sizes = @()
    foreach ($line in $lines) {
        if ($line -match '^\s*content-length:\s*(\d+)\s*$') { $sizes += [int64]$matches[1] }
    }
    if ($sizes.Count -gt 0) { return ($sizes | Select-Object -Last 1) }
    return 0
}

function Resolve-MihomoRelease {
    if ($MihomoVersion -ne '') {
        $tag = $MihomoVersion
        if (-not $tag.StartsWith('v')) { $tag = 'v' + $tag }
        $url = "https://github.com/MetaCubeX/mihomo/releases/download/$tag/mihomo-windows-amd64-$tag.zip"
        return [pscustomobject]@{ Tag = $tag; Url = $url; Size = 0 }
    }
    try {
        $raw = & curl.exe -sS --max-time 60 -H 'User-Agent: stellavc-compat-bench' 'https://api.github.com/repos/MetaCubeX/mihomo/releases/latest' 2>$null
        $rel = $raw | ConvertFrom-Json
        if ($rel.tag_name) {
            $asset = $rel.assets | Where-Object { $_.name -match '^mihomo-windows-amd64-v[0-9]+\.[0-9]+\.[0-9]+\.zip$' } | Select-Object -First 1
            if ($asset) {
                return [pscustomobject]@{ Tag = [string]$rel.tag_name; Url = [string]$asset.browser_download_url; Size = [int64]$asset.size }
            }
        }
        Write-Warning "GitHub API 未返回可用的 windows-amd64 资产，回退到固定版本。"
    } catch {
        Write-Warning "GitHub API 查询失败：$($_.Exception.Message)，回退到固定版本。"
    }
    $fallbackTag = 'v1.19.34'
    return [pscustomobject]@{
        Tag  = $fallbackTag
        Url  = "https://github.com/MetaCubeX/mihomo/releases/download/$fallbackTag/mihomo-windows-amd64-$fallbackTag.zip"
        Size = 0
    }
}

function Expand-MihomoZip([string]$ZipPath) {
    $extractDir = Join-Path $MihomoDir 'extracted'
    if (Test-Path $extractDir) { Remove-Item $extractDir -Recurse -Force }
    Expand-Archive -Path $ZipPath -DestinationPath $extractDir -Force
    $found = Get-ChildItem -Path $extractDir -Recurse -Filter 'mihomo*.exe' | Select-Object -First 1
    if (-not $found) { throw "压缩包 $ZipPath 中找不到 mihomo*.exe" }
    Copy-Item -Path $found.FullName -Destination $MihomoExe -Force
}

function Invoke-RangeDownload([string]$Url, [string]$Dest, [int64]$Size, [int]$Parts) {
    $chunk = [int64][math]::Ceiling($Size / $Parts)
    $processes = @()
    for ($i = 0; $i -lt $Parts; $i++) {
        $start = [int64]$i * $chunk
        if ($start -ge $Size) { break }
        $end = [math]::Min($start + $chunk - 1, $Size - 1)
        $segment = Join-Path $MihomoDir ("seg_{0:D2}.bin" -f $i)
        if (Test-Path $segment) { Remove-Item $segment -Force }
        $processes += Start-Process -FilePath 'curl.exe' `
            -ArgumentList @('-sS', '-L', '--retry', '3', '--max-time', '900', '-r', "$start-$end", '-o', $segment, $Url) `
            -NoNewWindow -PassThru
    }
    foreach ($p in $processes) { $p.WaitForExit() }
    $total = 0
    for ($i = 0; $i -lt $Parts; $i++) {
        $segment = Join-Path $MihomoDir ("seg_{0:D2}.bin" -f $i)
        if (Test-Path $segment) { $total += (Get-Item $segment).Length }
    }
    if ($total -ne $Size) { throw "分段下载不完整：$total/$Size 字节" }
    $out = [System.IO.File]::Create($Dest)
    try {
        for ($i = 0; $i -lt $Parts; $i++) {
            $segment = Join-Path $MihomoDir ("seg_{0:D2}.bin" -f $i)
            if (Test-Path $segment) {
                $in = [System.IO.File]::OpenRead($segment)
                try { $in.CopyTo($out) } finally { $in.Close() }
            }
        }
    } finally { $out.Close() }
    Get-ChildItem -Path $MihomoDir -Filter 'seg_*.bin' | Remove-Item -Force
}

function Install-Mihomo {
    if (-not (Test-Path $MihomoDir)) { New-Item -ItemType Directory -Force -Path $MihomoDir | Out-Null }

    # 已经手工下载好的 zip 优先使用。
    $existingZip = Get-ChildItem -Path $MihomoDir -Filter 'mihomo-windows-amd64-*.zip' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($existingZip -and $existingZip.Length -gt 10MB) {
        Write-Host "使用已有压缩包：$($existingZip.FullName)（$([math]::Round($existingZip.Length/1MB,2)) MB）"
        Expand-MihomoZip $existingZip.FullName
        return
    }

    $release = Resolve-MihomoRelease
    Write-Host "mihomo release: $($release.Tag)"
    Write-Host "下载地址: $($release.Url)"
    $zip = Join-Path $MihomoDir 'mihomo-windows-amd64.zip'
    if (Test-Path $zip) { Remove-Item $zip -Force }

    $expected = $release.Size
    if ($expected -le 0) { $expected = Get-RemoteSize $release.Url }
    Write-Host "预期大小: $expected 字节"

    # 直连下载；GitHub release 资产链路可能被限速，超时/不完整时改用分段并发下载。
    & curl.exe -sS -L --retry 2 --connect-timeout 20 --max-time 180 -o $zip $release.Url 2>$null
    $got = 0
    if (Test-Path $zip) { $got = (Get-Item $zip).Length }
    if ($expected -gt 0 -and $got -ne $expected) {
        Write-Warning "直连下载不完整（$got/$expected 字节），改用 16 路分段并发下载。"
        if (Test-Path $zip) { Remove-Item $zip -Force }
        Invoke-RangeDownload $release.Url $zip $expected 16
        $got = (Get-Item $zip).Length
    }
    if ($expected -gt 0 -and $got -ne $expected) {
        throw "mihomo 下载失败：$got/$expected 字节（$($release.Url)）"
    }
    $hash = (Get-FileHash -Path $zip -Algorithm SHA256).Hash
    "url=$($release.Url)`nsize=$got`nsha256=$hash`ndownloaded=$((Get-Date).ToString('s'))" | Set-Content -Path (Join-Path $MihomoDir 'download.txt') -Encoding ASCII
    Expand-MihomoZip $zip
}

# ---------------------------------------------------------------------------
# 0. 前置：Go 工具链、mihomo 可执行文件
# ---------------------------------------------------------------------------
Write-Step "检查工具链"
if (-not (Get-Command -Name $GoExe -ErrorAction SilentlyContinue)) { throw "找不到 Go: $GoExe" }
$goVersionText = (& $GoExe version 2>&1 | Out-String).Trim()
Write-Host $goVersionText

if (-not (Test-Path $MihomoExe)) {
    if ($SkipDownload) { throw "mihomo.exe 不存在（$MihomoExe）且指定了 -SkipDownload" }
    Write-Step "下载 mihomo（GitHub 官方 release）"
    Install-Mihomo
}
$mihomoVersionText = (& $MihomoExe -v 2>&1 | Out-String).Trim()
Write-Host "mihomo 版本: $mihomoVersionText"
$versionFile = Join-Path $MihomoDir 'VERSION.txt'
"$mihomoVersionText`nrecorded=$((Get-Date).ToString('s'))" | Set-Content -Path $versionFile -Encoding ASCII

# ---------------------------------------------------------------------------
# 1. 构建 harness / probe
# ---------------------------------------------------------------------------
Write-Step "构建 test/compat harness 与 probe"
if (-not (Test-Path $BinDir)) { New-Item -ItemType Directory -Force -Path $BinDir | Out-Null }
$HarnessExe = Join-Path $BinDir 'compat-harness.exe'
$ProbeExe = Join-Path $BinDir 'compat-probe.exe'
& $GoExe build -o $HarnessExe ./test/compat/harness
if ($LASTEXITCODE -ne 0) { throw "构建 compat-harness 失败（exit $LASTEXITCODE）" }
& $GoExe build -o $ProbeExe ./test/compat/probe
if ($LASTEXITCODE -ne 0) { throw "构建 compat-probe 失败（exit $LASTEXITCODE）" }
Write-Host "harness=$HarnessExe probe=$ProbeExe"

# ---------------------------------------------------------------------------
# 2. 启动 compat harness（hybrid-required）
# ---------------------------------------------------------------------------
Write-Step "启动 compat 监听（policy=hybrid-required）"
if (Test-Path $RunDir) { Remove-Item $RunDir -Recurse -Force }
New-Item -ItemType Directory -Force -Path $RunDir | Out-Null

$readyFile = Join-Path $RunDir 'ready.json'
$harnessOut = Join-Path $RunDir 'harness.out.log'
$harnessErr = Join-Path $RunDir 'harness.err.log'
$harnessDuration = "$($TimeoutSec + 180)s"
$harness = $null
$mihomo = $null
$exitCode = 1

try {
    $harness = Start-Process -FilePath $HarnessExe `
        -ArgumentList @('-policy', 'hybrid-required', '-ready-file', $readyFile, '-duration', $harnessDuration, '-log-level', 'debug') `
        -RedirectStandardOutput $harnessOut -RedirectStandardError $harnessErr -PassThru -NoNewWindow

    $deadline = (Get-Date).AddSeconds(30)
    while (-not (Test-Path $readyFile)) {
        if ($harness.HasExited) {
            $errText = ''
            if (Test-Path $harnessErr) { $errText = Get-Content $harnessErr -Raw }
            throw "compat-harness 提前退出（exit $($harness.ExitCode)）：$errText"
        }
        if ((Get-Date) -gt $deadline) { throw "等待 compat-harness ready 超时（30s）" }
        Start-Sleep -Milliseconds 200
    }
    $ready = Get-Content $readyFile -Raw | ConvertFrom-Json
    Write-Host ("compat 监听: {0}  http: {1}  udp-echo: {2}  admin: {3}" -f $ready.compat_addr, $ready.http_addr, $ready.udp_echo_addr, $ready.admin_addr)
    Write-Host ("policy={0}  cert_sha256={1}" -f $ready.policy, $ready.cert_sha256)
    Write-Host ("selftest: ok={0} group={1} tcp={2} udp={3}" -f $ready.selftest.ok, $ready.selftest.group, $ready.selftest.tcp, $ready.selftest.udp)
    if (-not $ready.selftest.ok) {
        throw ("兼容平面自测失败（真实 TLS 客户端 + Trojan 请求头/转发断言）：{0}" -f $ready.selftest.detail)
    }

    # 基线统计：harness 自测已经产生握手，后续断言只看 mihomo 触发的增量。
    $baselineRaw = (& curl.exe -sS --max-time 10 "http://$($ready.admin_addr)/stats" 2>&1 | Out-String)
    $baseline = $baselineRaw | ConvertFrom-Json
    $baseHybrid = [int64]$baseline.HybridHandshakes
    $baseClassic = [int64]$baseline.ClassicHandshakes
    $baseGroup = [int64]0
    if ($baseline.Groups -and $baseline.Groups.PSObject.Properties['X25519MLKEM768']) {
        $baseGroup = [int64]$baseline.Groups.PSObject.Properties['X25519MLKEM768'].Value
    }

    # -----------------------------------------------------------------------
    # 3. 生成并启动 mihomo
    # -----------------------------------------------------------------------
    Write-Step "启动 mihomo（trojan 出站 -> 127.0.0.1 compat 监听）"
    $mixedPort = Get-FreeTcpPort
    $compatPort = ($ready.compat_addr -split ':')[-1]
    $configText = @"
mixed-port: $mixedPort
allow-lan: false
mode: rule
log-level: info
ipv6: false
proxies:
  - name: stellavc-compat
    type: trojan
    server: 127.0.0.1
    port: $compatPort
    password: "$($ready.password)"
    sni: localhost
    skip-cert-verify: true
    udp: true
proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - stellavc-compat
rules:
  - MATCH,PROXY
"@
    $configPath = Join-Path $RunDir 'mihomo-config.yaml'
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($configPath, $configText, $utf8NoBom)
    Write-Host "mihomo config: $configPath （mixed-port=$mixedPort -> trojan 127.0.0.1:$compatPort）"

    $mihomoOut = Join-Path $RunDir 'mihomo.out.log'
    $mihomoErr = Join-Path $RunDir 'mihomo.err.log'
    $mihomo = Start-Process -FilePath $MihomoExe `
        -ArgumentList @('-d', $RunDir, '-f', $configPath) `
        -RedirectStandardOutput $mihomoOut -RedirectStandardError $mihomoErr -PassThru -NoNewWindow

    if (-not (Wait-TcpPort '127.0.0.1' $mixedPort $TimeoutSec)) {
        $log = ''
        if (Test-Path $mihomoOut) { $log = Get-Content $mihomoOut -Raw }
        if (Test-Path $mihomoErr) { $log += Get-Content $mihomoErr -Raw }
        throw "mihomo mixed-port $mixedPort 未就绪。mihomo 日志：`n$log"
    }
    Write-Host "mihomo mixed-port 就绪: 127.0.0.1:$mixedPort"

    # -----------------------------------------------------------------------
    # 4. 通过 mihomo 的 SOCKS5 端口验证 HTTP 与 UDP
    # -----------------------------------------------------------------------
    Write-Step "通过 mihomo 访问本机 HTTP 服务（断言 200）"
    $probeArgs = @(
        '-socks', "127.0.0.1:$mixedPort",
        '-url', "http://$($ready.http_addr)/health",
        '-expect', 'stellavc-compat-ok',
        '-timeout', '45s'
    )
    $udpExpected = (-not $SkipUDP) -and ("$($ready.udp_echo_addr)" -ne '')
    if ($udpExpected) { $probeArgs += @('-udp-target', $ready.udp_echo_addr) }

    $probeOutput = (& $ProbeExe @probeArgs 2>&1 | Out-String)
    $probeExit = $LASTEXITCODE
    Write-Host $probeOutput

    $probeJson = $null
    try { $probeJson = $probeOutput | ConvertFrom-Json } catch { $probeJson = $null }

    # -----------------------------------------------------------------------
    # 5. 服务端断言：TLS 协商组必须为 hybrid X25519MLKEM768
    # -----------------------------------------------------------------------
    Write-Step "校验服务端 TLS 协商组与握手计数"
    $statsRaw = (& curl.exe -sS --max-time 10 "http://$($ready.admin_addr)/stats" 2>&1 | Out-String)
    $stats = $statsRaw | ConvertFrom-Json
    $hybrid = [int64]$stats.HybridHandshakes
    $classic = [int64]$stats.ClassicHandshakes
    $handshakes = [int64]$stats.Handshakes
    $downgrades = [int64]$stats.Downgrades
    $groupCount = [int64]0
    $groupNames = @()
    if ($stats.Groups) {
        foreach ($p in $stats.Groups.PSObject.Properties) {
            $groupNames += ("{0}={1}" -f $p.Name, $p.Value)
            if ($p.Name -eq 'X25519MLKEM768') { $groupCount = [int64]$p.Value }
        }
    }
    Write-Host "handshakes=$handshakes hybrid=$hybrid classic=$classic downgrades=$downgrades groups=[$($groupNames -join ', ')]"
    Write-Host ("accepted={0} tcp_forwards={1} udp_forwards={2} bytes_in={3} bytes_out={4}" -f $stats.Accepted, $stats.TCPForwards, $stats.UDPForwards, $stats.BytesIn, $stats.BytesOut)
    $deltaHybrid = $hybrid - $baseHybrid
    $deltaClassic = $classic - $baseClassic
    $deltaGroup = $groupCount - $baseGroup
    Write-Host ("mihomo 触发的增量: hybrid+{0} classic+{1} X25519MLKEM768+{2}" -f $deltaHybrid, $deltaClassic, $deltaGroup)

    $groupLogLines = @()
    if (Test-Path $harnessOut) {
        $groupLogLines = Select-String -Path $harnessOut -Pattern 'group=' | ForEach-Object { $_.Line.Trim() }
    }
    foreach ($line in $groupLogLines) { Write-Host ("harness log: " + $line) }

    # -----------------------------------------------------------------------
    # 6. 判定
    # -----------------------------------------------------------------------
    Write-Step "判定"
    $failures = @()
    if ($null -eq $probeJson) {
        $failures += "probe 输出无法解析为 JSON"
    } else {
        if ($probeExit -ne 0) { $failures += "probe 退出码 $probeExit" }
        if ($probeJson.http_status -ne 200) { $failures += "HTTP 状态 $($probeJson.http_status) != 200" }
        if ($probeJson.http_body -ne 'stellavc-compat-ok') { $failures += "HTTP 响应体 '$($probeJson.http_body)' != 'stellavc-compat-ok'" }
        if ($udpExpected -and -not $probeJson.udp_echo) { $failures += "UDP 回显未验证" }
    }
    if ($deltaGroup -lt 1) { $failures += "mihomo 握手未协商 X25519MLKEM768（增量 +$deltaGroup，groups=[$($groupNames -join ', ')]）" }
    if ($deltaHybrid -lt 1) { $failures += "mihomo 未产生 hybrid 握手（增量 +$deltaHybrid）" }
    if ($deltaClassic -ne 0) { $failures += "hybrid-required 下 mihomo 出现 $deltaClassic 次经典组握手" }

    if ($failures.Count -eq 0) {
        $exitCode = 0
        Write-Host ""
        Write-Host "RESULT: PASS" -ForegroundColor Green
        Write-Host ("  mihomo          : {0}" -f $mihomoVersionText)
        Write-Host ("  compat/listen   : {0} (policy=hybrid-required)" -f $ready.compat_addr)
        Write-Host ("  mihomo mixed    : 127.0.0.1:{0}" -f $mixedPort)
        Write-Host ("  tls group       : X25519MLKEM768 (mihomo hybrid handshakes=+{0}, classic=+{1})" -f $deltaHybrid, $deltaClassic)
        Write-Host ("  http            : status={0} body={1}" -f $probeJson.http_status, $probeJson.http_body)
        if ($udpExpected) { Write-Host ("  udp echo        : {0}" -f $probeJson.udp_echo) }
        Write-Host ("  run logs        : {0}" -f $RunDir)
    } else {
        $exitCode = 1
        Write-Host ""
        Write-Host "RESULT: FAIL" -ForegroundColor Red
        foreach ($f in $failures) { Write-Host ("  - " + $f) }
        Write-Host "  harness log : $harnessOut"
        Write-Host "  mihomo log  : $(Join-Path $RunDir 'mihomo.out.log')"
        if (Test-Path $harnessOut) { Write-Host "`n--- harness 日志尾部 ---"; Get-Content $harnessOut -Tail 40 | ForEach-Object { Write-Host $_ } }
        if (Test-Path (Join-Path $RunDir 'mihomo.out.log')) { Write-Host "`n--- mihomo 日志尾部 ---"; Get-Content (Join-Path $RunDir 'mihomo.out.log') -Tail 40 | ForEach-Object { Write-Host $_ } }
    }
} finally {
    if ($mihomo -ne $null -and -not $mihomo.HasExited) { Stop-Process -Id $mihomo.Id -Force -ErrorAction SilentlyContinue }
    if ($harness -ne $null -and -not $harness.HasExited) { Stop-Process -Id $harness.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 200
    Write-Host "运行日志保留在: $RunDir"
}

exit $exitCode
