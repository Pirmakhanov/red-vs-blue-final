$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Test-CommandAvailable {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    return $null -ne (Get-Command $Name -ErrorAction SilentlyContinue)
}

function Write-StatusLine {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Label,

        [Parameter(Mandatory = $true)]
        [bool]$Ok,

        [Parameter(Mandatory = $true)]
        [AllowEmptyString()]
        [string]$Details
    )

    $state = if ($Ok) { "OK" } else { "FAIL" }
    Write-Host ("[{0}] {1}: {2}" -f $state, $Label, $Details)
}

function Invoke-CommandCapture {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter()]
        [string[]]$Arguments = @()
    )

    $stdoutFile = [System.IO.Path]::GetTempFileName()
    $stderrFile = [System.IO.Path]::GetTempFileName()

    try {
        $process = Start-Process `
            -FilePath $FilePath `
            -ArgumentList $Arguments `
            -NoNewWindow `
            -Wait `
            -PassThru `
            -RedirectStandardOutput $stdoutFile `
            -RedirectStandardError $stderrFile

        $stdout = if (Test-Path $stdoutFile) { Get-Content $stdoutFile -Raw } else { "" }
        $stderr = if (Test-Path $stderrFile) { Get-Content $stderrFile -Raw } else { "" }
        $combined = @($stdout, $stderr) -join [Environment]::NewLine
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            Output = $combined.Trim()
        }
    }
    finally {
        Remove-Item $stdoutFile, $stderrFile -ErrorAction SilentlyContinue
    }
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
$allOk = $true
$pythonOk = $false
$daemonOk = $false

Set-Location $repoRoot

$pythonExists = Test-CommandAvailable -Name "python"
if ($pythonExists) {
    $pythonVersion = Invoke-CommandCapture -FilePath "python" -Arguments @("--version")
    $pythonPath = Invoke-CommandCapture -FilePath "where" -Arguments @("python")
    $pythonPathDetails = if ([string]::IsNullOrWhiteSpace($pythonPath.Output)) { "where python returned no output" } else { $pythonPath.Output }
    $pythonOk = ($pythonVersion.ExitCode -eq 0) -and ($pythonPath.ExitCode -eq 0)
    Write-StatusLine -Label "Python version" -Ok $pythonOk -Details ($pythonVersion.Output)
    Write-StatusLine -Label "Python path" -Ok $pythonOk -Details $pythonPathDetails
    if (-not $pythonOk) {
        $allOk = $false
    }
}
else {
    Write-StatusLine -Label "Python" -Ok $false -Details "python was not found in PATH"
    $allOk = $false
}

$dockerExists = Test-CommandAvailable -Name "docker"
if ($dockerExists) {
    $dockerVersion = Invoke-CommandCapture -FilePath "docker" -Arguments @("--version")
    $composeVersion = Invoke-CommandCapture -FilePath "docker" -Arguments @("compose", "version")
    $dockerInfo = Invoke-CommandCapture -FilePath "docker" -Arguments @("info")

    $dockerVersionOk = $dockerVersion.ExitCode -eq 0
    $composeOk = $composeVersion.ExitCode -eq 0
    $daemonOk = $dockerInfo.ExitCode -eq 0

    Write-StatusLine -Label "Docker version" -Ok $dockerVersionOk -Details ($dockerVersion.Output)
    Write-StatusLine -Label "Docker Compose version" -Ok $composeOk -Details ($composeVersion.Output)
    Write-StatusLine -Label "Docker daemon" -Ok $daemonOk -Details $(if ($daemonOk) { "docker info succeeded" } else { $dockerInfo.Output })

    if (-not $dockerVersionOk -or -not $composeOk -or -not $daemonOk) {
        $allOk = $false
    }
}
else {
    Write-StatusLine -Label "Docker" -Ok $false -Details "docker was not found in PATH"
    Write-StatusLine -Label "Docker Compose version" -Ok $false -Details "docker is unavailable"
    Write-StatusLine -Label "Docker daemon" -Ok $false -Details "docker is unavailable"
    $allOk = $false
}

$requiredFiles = @(
    "docker-compose.yml",
    "requirements.txt",
    "scripts/rebuild_all.ps1"
)

foreach ($relativePath in $requiredFiles) {
    $fullPath = Join-Path $repoRoot $relativePath
    $exists = Test-Path $fullPath
    Write-StatusLine -Label "Required file" -Ok $exists -Details $relativePath
    if (-not $exists) {
        $allOk = $false
    }
}

Write-Host ""
if ($allOk) {
    Write-Host "Environment ready for full rebuild."
}
elseif ($pythonOk -and -not $daemonOk) {
    Write-Host "Only -SkipDocker mode is available (Docker daemon not running)."
}
else {
    Write-Host "Environment NOT ready."
}

exit $(if ($allOk) { 0 } else { 1 })
