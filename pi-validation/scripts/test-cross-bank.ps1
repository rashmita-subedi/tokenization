# Cross-bank mobile rule tests. Works in Windows PowerShell 5.1 and PowerShell 7.
#
# The service must be running with /validate on and a test bank STRICTBANK that only accepts 98xxxxxxxx:
#   cd C:\Users\User\projects\Tokenization\pi-validation
#   .\mvnw.cmd spring-boot:run "-Dspring-boot.run.arguments=--validation.validate-endpoint-enabled=true --validation.mobile-regex-by-bank.STRICTBANK=^98[0-9]{8}$"
#
# Then, in a second window:
#   powershell -ExecutionPolicy Bypass -File .\scripts\test-cross-bank.ps1

param([string]$Base = 'http://localhost:8092')

function Send-Request([string]$Method, [string]$Path, [string]$Body, [hashtable]$Headers = @{}) {
    $args = @{ Uri = "$Base$Path"; Method = $Method; Headers = $Headers; UseBasicParsing = $true }
    if ($Body) { $args.Body = $Body; $args.ContentType = 'application/json' }
    try {
        $r = Invoke-WebRequest @args
        return @{ Status = [int]$r.StatusCode; Body = [string]$r.Content }
    } catch [System.Net.WebException] {
        $resp = $_.Exception.Response
        if ($null -eq $resp) { throw "Service not reachable at $Base. Is it running?" }
        # PowerShell has already read the error body; it is kept in ErrorDetails.
        $text = if ($_.ErrorDetails) { $_.ErrorDetails.Message } else { '' }
        return @{ Status = [int]$resp.StatusCode; Body = $text }
    }
}

$cases = @(
    @{ Name = '1 no bank, 96 number (default rule)';       Expect = 200; Method = 'POST'; Path = '/validate'; Body = '{"customerNumber":"9612345678"}' },
    @{ Name = '2 X-Bank-Code STRICTBANK, 96 number';       Expect = 400; Method = 'POST'; Path = '/validate'; Body = '{"customerNumber":"9612345678"}'; Headers = @{ 'X-Bank-Code' = 'STRICTBANK' } },
    @{ Name = '3 body bankCode STRICTBANK, 96 number';     Expect = 400; Method = 'POST'; Path = '/validate'; Body = '{"bankCode":"STRICTBANK","customerNumber":"9612345678"}' },
    @{ Name = '4 lower-case strictbank, 96 number';        Expect = 400; Method = 'POST'; Path = '/validate'; Body = '{"bankCode":"strictbank","customerNumber":"9612345678"}' },
    @{ Name = '5 header OTHER vs body STRICTBANK';         Expect = 400; Method = 'POST'; Path = '/validate'; Body = '{"bankCode":"STRICTBANK","customerNumber":"9612345678"}'; Headers = @{ 'X-Bank-Code' = 'OTHER' } },
    @{ Name = '6 STRICTBANK, 98 number';                   Expect = 200; Method = 'POST'; Path = '/validate'; Body = '{"bankCode":"STRICTBANK","customerNumber":"9812345678"}'; Headers = @{ 'X-Bank-Code' = 'STRICTBANK' } },
    @{ Name = '7 NARBNPKA, 96 number';                     Expect = 200; Method = 'POST'; Path = '/validate'; Body = '{"bankCode":"NARBNPKA","customerNumber":"9612345678"}' },
    @{ Name = '8 proxy /v4, banks differ (never reaches central)'; Expect = 400; Method = 'POST'; Path = '/v4/customer/registration'; Body = '{"bankCode":"STRICTBANK","customerNumber":"9612345678"}'; Headers = @{ 'X-Bank-Code' = 'OTHER' } },
    @{ Name = '9 proxy /v4, bank in query string';         Expect = 400; Method = 'GET';  Path = '/v4/customer?bankCode=STRICTBANK&customerNumber=9612345678' }
)

$failed = 0
foreach ($c in $cases) {
    $h = if ($c.Headers) { $c.Headers } else { @{} }
    $r = Send-Request $c.Method $c.Path $c.Body $h
    $errors = ([regex]::Matches($r.Body, '"field":"([^"]*)","message":"([^"]*)"') | ForEach-Object { "$($_.Groups[1].Value): $($_.Groups[2].Value)" }) -join '; '
    $ok = $r.Status -eq $c.Expect
    if (-not $ok) { $failed++ }
    $mark = if ($ok) { 'PASS' } else { 'FAIL' }
    $color = if ($ok) { 'Green' } else { 'Red' }
    Write-Host ("{0}  {1,-52} got {2} (expected {3})  {4}" -f $mark, $c.Name, $r.Status, $c.Expect, $errors) -ForegroundColor $color
}
Write-Host ''
if ($failed -eq 0) { Write-Host "All $($cases.Count) cross-bank cases passed." -ForegroundColor Green }
else { Write-Host "$failed of $($cases.Count) cases FAILED." -ForegroundColor Red; exit 1 }
