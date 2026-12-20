<#
.SYNOPSIS
  집 PC(Windows 11 / Docker PostgreSQL 16)에서 E1~E4 full 프로필을 N회(기본 5회) 반복 실행하고
  중앙값 / IQR 요약 JSON(pg_full_5x_summary.json)을 자동 산출한다.

.DESCRIPTION
  실행 흐름은 다음과 같다.
    1) docker compose -f docker\docker-compose.yml up -d
    2) 컨테이너 qmigrate-pg16 이 healthy 가 될 때까지 대기(최대 HealthTimeoutSeconds)
    3) i = 1..Repeats:
         python scripts\run_zero_downtime_e1_e4.py --dsn <DSN> --profile full
             --seed (SeedStart + i - 1) --workdir <WorkDir>\round<i>_seed<seed>
             --out <OutDir>\pg_full_<N>x_round<i>_seed<seed>.json
       * 시드 기본값 42..46 (라운드마다 분리되어 재현 가능)
       * E3 SoftHSM2 가 설치되어 있지 않아도 러너가 softhsm2.available=false 로 기록하고
         0 으로 종료하므로 반복은 중단되지 않는다(HSM 환경 변수는 건드리지 않는다).
    4) python scripts\summarize_repeats.py --inputs <라운드 JSON들> --out <요약 JSON>
         --expected N --strict
       -> 각 지표의 median / Q1 / Q3 / IQR 과 가설 판정 집계 JSON 생성
    5) finally: docker compose -f docker\docker-compose.yml down (오류가 나도 항상 정리)

  기본 출력 경로:
    - 라운드 JSON : paper\zero_downtime_q1\repeats\pg_full_5x_round<i>_seed<seed>.json
    - 요약 JSON   : paper\zero_downtime_q1\repeats\pg_full_5x_summary.json
    - 작업 폴더   : poc\out\zero_downtime\repeats_5x (poc\out\ 은 .gitignore 대상)

.PARAMETER Repeats
  반복 횟수(기본 5).
.PARAMETER SeedStart
  첫 라운드 시드. 라운드 i 의 시드는 SeedStart + (i - 1) (기본 42 -> 42..46).
.PARAMETER OutDir
  라운드 JSON 과 요약 JSON 을 저장할 폴더. 기본값: 이 스크립트 폴더의 repeats\.
.PARAMETER WorkDir
  러너의 --workdir(키스토어·임시 파일). 기본값: poc\out\zero_downtime\repeats_5x.
.PARAMETER SummaryName
  요약 JSON 파일명(기본 pg_full_5x_summary.json).
.PARAMETER Dsn
  PostgreSQL 16 DSN. 기본값은 docker/docker-compose.yml 의 로컬 실험용 자격 증명.
.PARAMETER LeaveRunning
  지정하면 끝난 뒤 docker compose down 을 수행하지 않는다(기본은 항상 down).

.EXAMPLE
  # 저장소 루트에서 원샷 실행 (Docker Desktop 실행 중이어야 함)
  powershell -ExecutionPolicy Bypass -File paper\zero_downtime_q1\run_5x_pg.ps1

.EXAMPLE
  # 반복 횟수·시드·출력 폴더 지정
  powershell -ExecutionPolicy Bypass -File paper\zero_downtime_q1\run_5x_pg.ps1 -Repeats 5 -SeedStart 42 -OutDir C:\work\qmigrate_poc\paper\zero_downtime_q1\repeats

.NOTES
  종료 코드: 0 = 모든 라운드 실행 + 요약 성공, 1 = 일부 라운드 실패/누락 또는 요약 실패.
  요약만 다시 만들려면(집 PC, poc\ 폴더에서):
    python scripts\summarize_repeats.py --input-dir ..\paper\zero_downtime_q1\repeats ^
        --pattern "pg_full_5x_round*.json" --out ..\paper\zero_downtime_q1\repeats\pg_full_5x_summary.json --expected 5
#>
[CmdletBinding()]
param(
    [int]$Repeats = 5,
    [int]$SeedStart = 42,
    [string]$Dsn = "postgresql://qmigrate:qmigrate_local_demo@localhost:5432/qmigrate",
    [string]$Profile = "full",
    [string]$Python = "python",
    [string]$OutDir = "",
    [string]$SummaryName = "pg_full_5x_summary.json",
    [string]$WorkDir = "",
    [string]$ContainerName = "qmigrate-pg16",
    [int]$HealthTimeoutSeconds = 90,
    [switch]$LeaveRunning
)

$ErrorActionPreference = "Stop"

if ($Repeats -lt 1) { throw "Repeats must be >= 1 (got $Repeats)." }

$ScriptDir = $PSScriptRoot
$RepoRoot  = (Resolve-Path (Join-Path $ScriptDir "..\..")).Path
$PocDir    = Join-Path $RepoRoot "poc"
$Compose   = Join-Path $RepoRoot "docker\docker-compose.yml"
$Runner    = Join-Path $PocDir "scripts\run_zero_downtime_e1_e4.py"
$Summarizer = Join-Path $PocDir "scripts\summarize_repeats.py"

if ([string]::IsNullOrWhiteSpace($OutDir)) { $OutDir = Join-Path $ScriptDir "repeats" }
if ([string]::IsNullOrWhiteSpace($WorkDir)) { $WorkDir = Join-Path $PocDir "out\zero_downtime\repeats_5x" }
$OutDir  = [System.IO.Path]::GetFullPath($OutDir)
$WorkDir = [System.IO.Path]::GetFullPath($WorkDir)
New-Item -ItemType Directory -Force -Path $OutDir  | Out-Null
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
$SummaryPath = Join-Path $OutDir $SummaryName

foreach ($required in @($Compose, $Runner, $Summarizer)) {
    if (-not (Test-Path -LiteralPath $required)) { throw "Required file not found: $required" }
}
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
    throw "docker 명령을 찾을 수 없습니다. Docker Desktop 을 실행하고 PATH 를 확인하세요."
}
& $Python --version | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Python 실행 실패: $Python" }

function Get-ContainerHealth {
    param([string]$Name)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"
    try {
        $status = & docker inspect --format "{{.State.Health.Status}}" $Name 2>$null
        if ($LASTEXITCODE -ne 0) { return $null }
        if ($null -eq $status) { return $null }
        return ($status | Select-Object -First 1).ToString().Trim()
    } finally {
        $ErrorActionPreference = $prev
    }
}

$prevIoEncoding = $env:PYTHONIOENCODING
$env:PYTHONIOENCODING = "utf-8"
$composeStarted = $false
$roundFiles = New-Object System.Collections.ArrayList
$failedRounds = New-Object System.Collections.ArrayList
$sumCode = 1

Write-Host "=============================================================="
Write-Host "Q-Migrate 5x PostgreSQL 16 반복 실행"
Write-Host "  RepoRoot : $RepoRoot"
Write-Host "  Profile  : $Profile · Repeats : $Repeats · Seeds : $SeedStart..$($SeedStart + $Repeats - 1)"
Write-Host "  OutDir   : $OutDir"
Write-Host "  WorkDir  : $WorkDir"
Write-Host "=============================================================="

try {
    Write-Host "[docker] docker compose -f `"$Compose`" up -d"
    & docker compose -f $Compose up -d
    if ($LASTEXITCODE -ne 0) { throw "docker compose up 실패 (exit=$LASTEXITCODE)" }
    $composeStarted = $true

    Write-Host "[docker] waiting for container '$ContainerName' to become healthy (timeout ${HealthTimeoutSeconds}s) ..."
    $deadline = (Get-Date).AddSeconds($HealthTimeoutSeconds)
    $healthy = $false
    while ((Get-Date) -lt $deadline) {
        $health = Get-ContainerHealth -Name $ContainerName
        if ($health -eq "healthy") { $healthy = $true; break }
        Start-Sleep -Seconds 2
    }
    if (-not $healthy) {
        throw "컨테이너 '$ContainerName' 이 ${HealthTimeoutSeconds}초 안에 healthy 가 되지 않았습니다."
    }
    Write-Host "[docker] container is healthy."

    Push-Location $PocDir
    try {
        for ($i = 1; $i -le $Repeats; $i++) {
            $seed = $SeedStart + ($i - 1)
            $roundOut  = Join-Path $OutDir  ("pg_full_{0}x_round{1}_seed{2}.json" -f $Repeats, $i, $seed)
            $roundWork = Join-Path $WorkDir ("round{0}_seed{1}" -f $i, $seed)
            New-Item -ItemType Directory -Force -Path $roundWork | Out-Null
            if (Test-Path -LiteralPath $roundOut) { Remove-Item -LiteralPath $roundOut -Force }

            Write-Host ""
            Write-Host ("[repeat {0}/{1}] seed={2} -> {3}" -f $i, $Repeats, $seed, $roundOut)
            $runArgs = @(
                $Runner,
                "--dsn", $Dsn,
                "--profile", $Profile,
                "--seed", "$seed",
                "--workdir", $roundWork,
                "--out", $roundOut
            )
            & $Python @runArgs
            $runCode = $LASTEXITCODE
            if ($runCode -ne 0) {
                Write-Warning ("라운드 {0} (seed={1}) 가 exit={2} 로 끝났습니다. 다음 라운드를 계속 진행합니다." -f $i, $seed, $runCode)
                $null = $failedRounds.Add($i)
            }
            if (Test-Path -LiteralPath $roundOut) {
                $null = $roundFiles.Add($roundOut)
            } else {
                Write-Warning ("라운드 {0} 결과 JSON 이 없습니다: {1}" -f $i, $roundOut)
                if (-not $failedRounds.Contains($i)) { $null = $failedRounds.Add($i) }
            }
        }
    } finally {
        Pop-Location
    }
} finally {
    if ($composeStarted -and (-not $LeaveRunning)) {
        Write-Host ""
        Write-Host "[docker] docker compose -f `"$Compose`" down"
        & docker compose -f $Compose down
        if ($LASTEXITCODE -ne 0) { Write-Warning "docker compose down 이 exit=$LASTEXITCODE 로 끝났습니다." }
    } elseif ($LeaveRunning) {
        Write-Host "[docker] -LeaveRunning 지정됨: 컨테이너를 그대로 둡니다."
    }
    if ($null -eq $prevIoEncoding) { Remove-Item Env:PYTHONIOENCODING -ErrorAction SilentlyContinue }
    else { $env:PYTHONIOENCODING = $prevIoEncoding }
}

Write-Host ""
Write-Host "=============================================================="
Write-Host "중앙값 / IQR 요약 생성"
Write-Host "=============================================================="
if ($roundFiles.Count -eq 0) {
    Write-Warning "집계할 라운드 JSON 이 없어 요약을 만들지 못했습니다."
    exit 1
}

$sumArgs = @(
    $Summarizer,
    "--inputs"
) + @($roundFiles) + @(
    "--out", $SummaryPath,
    "--expected", "$Repeats",
    "--strict"
)
& $Python @sumArgs
$sumCode = $LASTEXITCODE

Write-Host ""
Write-Host ("완료: 라운드 {0}/{1} · 실패 라운드 [{2}] · 요약 코드 {3}" -f $roundFiles.Count, $Repeats, ($failedRounds -join ","), $sumCode)
Write-Host "  라운드 JSON : $OutDir"
Write-Host "  요약 JSON   : $SummaryPath"

if (($failedRounds.Count -gt 0) -or ($roundFiles.Count -lt $Repeats) -or ($sumCode -ne 0)) {
    exit 1
}
exit 0
