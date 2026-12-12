<#
.SYNOPSIS
  Runs the StellaVC performance suite and writes a timestamped report.

.DESCRIPTION
  Builds nothing itself; it runs the Go benchmarks in test/perf, which start an
  in-process server+client pair over loopback, then stores the raw output under
  bench/results/.

.EXAMPLE
  pwsh -File bench/run.ps1 -BenchTime 2s
#>
param(
    [string]$BenchTime = "1s",
    [string]$Pattern = ".",
    [string]$OutDir = "bench/results"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$go = Join-Path $root ".tools/goroot/go/bin/go.exe"
if (-not (Test-Path $go)) {
    $go = "go"
}
$env:PATH = (Join-Path $root ".tools/goroot/go/bin") + ";" + $env:PATH

New-Item -ItemType Directory -Force -Path (Join-Path $root $OutDir) | Out-Null
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$out = Join-Path $root "$OutDir/perf-$stamp.txt"

Push-Location $root
try {
    Write-Host "== StellaVC performance suite ==" -ForegroundColor Cyan
    Write-Host "go:        $go"
    Write-Host "benchtime: $BenchTime"
    Write-Host "output:    $out"
    $cmd = @("test", "./test/perf/", "-run", "xxx", "-bench", $Pattern, "-benchtime", $BenchTime, "-count", "1", "-timeout", "30m")
    & $go @cmd 2>&1 | Tee-Object -FilePath $out
} finally {
    Pop-Location
}

Write-Host ""
Write-Host "saved: $out" -ForegroundColor Green
