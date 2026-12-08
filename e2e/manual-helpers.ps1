# Helpers for MANUAL_TEST_PLAN.md in Windows PowerShell 5.1. Load in every new window:
#     . C:\Users\User\projects\Tokenization\e2e\manual-helpers.ps1
# If scripts are blocked:  Set-ExecutionPolicy -Scope Process Bypass   then load again.

$global:ROOT = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$global:BASH = 'C:\Program Files\Git\bin\bash.exe'
$global:H2   = Join-Path $HOME '.m2\repository\com\h2database\h2\2.3.232\h2-2.3.232.jar'
$global:TM   = Join-Path $HOME 'tok-manual'          # scratch folder for parts 1 to 4

# t LABEL URL [BODY] [-H @{Header='value'}] [-Method GET|POST] [-ContentType type]
# Plain HTTP request (parts 1 to 4). With a body it POSTs, without one it GETs. Prints the body and [HTTP status].
function global:t {
    param([Parameter(Mandatory)][string]$Label, [Parameter(Mandatory)][string]$Url, [string]$Body,
          [hashtable]$H = @{}, [string]$Method, [string]$ContentType = 'application/json; charset=utf-8')
    if (-not $Method) { $Method = if ($Body) { 'POST' } else { 'GET' } }
    $p = @{ Uri = $Url; Method = $Method; Headers = $H; UseBasicParsing = $true; TimeoutSec = 30 }
    if ($Body) { $p.Body = [Text.Encoding]::UTF8.GetBytes($Body); $p.ContentType = $ContentType }
    Write-Host "--- $Label"
    try {
        $r = Invoke-WebRequest @p
        $content = $r.Content
        if ($content -is [byte[]]) { $content = [Text.Encoding]::UTF8.GetString($content) }   # e.g. actuator content types
        "$content  [HTTP $($r.StatusCode)]"
    } catch [System.Net.WebException] {
        $resp = $_.Exception.Response
        if ($null -eq $resp) { "[NO CONNECTION] $($_.Exception.Message)"; return }
        $text = $_.ErrorDetails.Message
        if (-not $text) { $text = (New-Object IO.StreamReader($resp.GetResponseStream())).ReadToEnd() }
        "$text  [HTTP $([int]$resp.StatusCode)]"
    }
}

# reg MOBILE: a short registration body (stand-in Central and part 5).
function global:reg([string]$Mobile) {
    '{"bankCode":"NARBNPKA","customerNumber":"' + $Mobile + '","firstName":"Ram","lastName":"Sharma","accountNumber":"22334455436","email":"ram@example.com","channel":"MOBILE_BANKING"}'
}

# regFull MOBILE: the full body the real Central (customer-be) expects.
function global:regFull([string]$Mobile) {
    '{"customerNumber":"' + $Mobile + '","email":"ram@example.com","gender":"Male","agreed":true,"bankCode":"NARBNPKA","branchName":"Main Branch","branchCode":"001","accountName":"RAM SHARMA","accountNumber":"22334455436","accountType":"SAVING","channel":"MOBILE_BANKING","firstName":"Ram","middleName":"K","lastName":"Sharma","address":"Kathmandu"}'
}

# key FILE: the tbk_... API key printed by the broker's add-bank command into FILE.
function global:key([string]$File) { (Select-String -Path $File -Pattern 'tbk_[A-Za-z0-9_-]+').Matches[0].Value }

# Load-E2e: after "run-e2e.sh --keep" is up, loads its URLs and keys ($SCB, $NIC, $CENTRAL, $AGENT_TOKENIZE_KEY, ...).
function global:Load-E2e {
    $file = Join-Path $global:ROOT 'e2e\work\manual.env'
    if (-not (Test-Path $file)) { Write-Host "No $file yet: start run-e2e.sh --keep first and wait for 'Press Ctrl+C'."; return }
    $n = 0
    foreach ($line in Get-Content $file) {
        if ($line -match '^\s*(#|declare|export MSYS|.*\(\)\s*\{)') { continue }
        foreach ($m in [regex]::Matches(($line -replace '^export ', ''), '([A-Z][A-Z0-9_]*)=(\S+)')) {
            $name = $m.Groups[1].Value; $val = $m.Groups[2].Value
            if ($name -in 'SCB_ENV', 'NIC_ENV') { continue }
            $val = $val -replace '^/([a-zA-Z])/', '$1:/'           # /c/Users/... -> c:/Users/...
            Set-Variable -Name $name -Value $val -Scope Global; $n++
        }
    }
    Write-Host "Loaded $n values (`$SCB, `$NIC, `$VALIDATION, `$CENTRAL, `$BROKER, `$VAULT_SCB, `$VAULT_NIC, keys, `$WORK)."
}

# c URL [BODY] [-H 'Header: value', ...] [-As client-module|agent-scb|agent-nic|rogue|none]
# mTLS request for part 5 through e2e/Call.java (Windows curl cannot present these client certificates).
function global:c {
    param([Parameter(Mandatory)][string]$Url, [string]$Body, [string[]]$H = @(), [string]$As = 'client-module')
    $args2 = @("$global:ROOT\e2e\Call.java", $global:WORK, $As, $Url)
    if ($Body) {                                               # via a file: PowerShell 5.1 mangles JSON arguments to java
        $f = Join-Path $env:TEMP 'tok-manual-body.json'
        [IO.File]::WriteAllText($f, $Body, (New-Object Text.UTF8Encoding($false)))
        $args2 += "@$f"
    }
    $args2 += $H
    & java @args2
}

# bashrun 'commands': runs Bash commands from the Tokenization folder with manual.env loaded (for the few steps that
# drive the e2e scripts: backfill, start-up guards, share services). Writes them to a file, so quotes survive.
function global:bashrun([Parameter(Mandatory)][string]$Script) {
    $f = Join-Path $env:TEMP 'tok-manual-step.sh'
    $text = "cd `"`$(cygpath -u '$($global:ROOT)')`"`n[ -f e2e/work/manual.env ] && source e2e/work/manual.env`n$Script`n"
    [IO.File]::WriteAllText($f, ($text -replace "`r", ''))
    & $global:BASH $f
}

# Oprf-Walkthrough ["mobile as typed"]: threshold mode (run-e2e.sh --threshold --keep, then Load-E2e). Does what the agent
# does for a new mobile, step by step, against the real share services and registry, printing every value.
function global:Oprf-Walkthrough([string]$Mobile = '+977 984-123-4567') {
    if (-not $global:SHARE_KEY_SCB_SCB) { Write-Host 'Start "run-e2e.sh --threshold --keep" and run Load-E2e first.'; return }
    $tb = Join-Path $global:ROOT 'token-broker-java'
    if (-not (Test-Path "$tb\target\cp.txt")) {
        Push-Location $tb; .\mvnw.cmd -q dependency:build-classpath "-Dmdep.outputFile=target/cp.txt" "-Dmdep.includeScope=runtime"; Pop-Location
    }
    foreach ($n in 'PW','REGISTRY','BROKER_KEY_SCB','BROKER_KEY_NIC','SHARE_KEY_SCB_SCB','SHARE_KEY_SCB_NIC','SHARE_KEY_NIC_SCB','SHARE_KEY_NIC_NIC','SHARE_KEY_B3_SCB','SHARE_KEY_B3_NIC') {
        Set-Item "env:$n" (Get-Variable -Name $n -Scope Global -ValueOnly)
    }
    $cp = "$tb\target\classes;" + (Get-Content "$tb\target\cp.txt" -Raw).Trim()
    $m = Join-Path $env:TEMP 'tok-manual-mobile.txt'                  # via a file: PowerShell 5.1 mangles quoted args
    [IO.File]::WriteAllText($m, $Mobile)
    & java -cp $cp "$global:ROOT\e2e\OprfWalkthrough.java" $global:WORK "@$m" 2>&1 | Where-Object { "$_" -notmatch '^SLF4J' }
}

# h2 DBFILE SQL: query an H2 database file while its service runs (parts 1 and 3).
function global:h2([string]$Db, [string]$Sql) {
    & java -cp $global:H2 org.h2.tools.Shell -url "jdbc:h2:file:$Db;AUTO_SERVER=TRUE" -user sa -sql $Sql
}

Write-Host "Manual test helpers loaded: t, reg, regFull, key, h2, Load-E2e, c, bashrun.  ROOT=$global:ROOT"
