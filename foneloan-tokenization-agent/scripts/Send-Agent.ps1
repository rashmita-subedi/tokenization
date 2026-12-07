# Helper for manual testing against the tokenization agent.
# Load it into the current PowerShell session with:
#   . C:\Users\User\projects\Tokenization\tokenization-agent\scripts\Send-Agent.ps1
# Then:  Send-Agent '/v4/customer/registration' $body [@{ Authorization = '...' }]

function Send-Agent {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Json,
        [hashtable]$Headers = @{},
        [string]$Base = 'http://localhost:8091'
    )
    try {
        $r = Invoke-WebRequest -UseBasicParsing -Method Post -Uri "$Base$Path" `
             -ContentType 'application/json' -Body $Json -Headers $Headers
        "$($r.StatusCode)"
        $r.Content
    } catch {
        $resp = $_.Exception.Response
        if (-not $resp) { throw }
        [int]$resp.StatusCode
        # Windows PowerShell 5.1 has usually consumed the error stream already and put the body in ErrorDetails
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) {
            $_.ErrorDetails.Message
        } else {
            (New-Object IO.StreamReader($resp.GetResponseStream())).ReadToEnd()
        }
    }
}
