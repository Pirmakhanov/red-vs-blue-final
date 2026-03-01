$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Assert-CommandAvailable {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name
    )

    $command = Get-Command $Name -ErrorAction SilentlyContinue
    if ($null -eq $command) {
        throw "Required command '$Name' was not found in PATH."
    }
}

function Invoke-ExternalCommand {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [Parameter()]
        [string[]]$Arguments = @()
    )

    & $FilePath @Arguments
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
        $argString = if ($Arguments.Count -gt 0) { " " + ($Arguments -join " ") } else { "" }
        throw "Command failed with exit code ${exitCode}: $FilePath$argString"
    }
}

function Invoke-Step {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Label,

        [Parameter(Mandatory = $true)]
        [scriptblock]$Action
    )

    Write-Host ""
    Write-Host "==> $Label"
    & $Action
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
$composeStarted = $false
$exitCode = 0

try {
    Set-Location $repoRoot

    if (-not (Test-Path (Join-Path $repoRoot "docker-compose.yml"))) {
        throw "docker-compose.yml was not found in the repository root: $repoRoot"
    }

    Invoke-Step -Label "Checking prerequisites" -Action {
        Assert-CommandAvailable -Name "python"
        Assert-CommandAvailable -Name "docker"
        Invoke-ExternalCommand -FilePath "python" -Arguments @("--version")
        Invoke-ExternalCommand -FilePath "docker" -Arguments @("--version")
        Invoke-ExternalCommand -FilePath "docker" -Arguments @("compose", "version")
    }

    Invoke-Step -Label "Starting docker compose" -Action {
        Invoke-ExternalCommand -FilePath "docker" -Arguments @("compose", "up", "-d", "--build")
    }
    $composeStarted = $true

    Invoke-Step -Label "Running experiments" -Action {
        Invoke-ExternalCommand -FilePath "python" -Arguments @("scripts/run_experiments.py", "--mode", "all", "--episodes", "50")
    }

    Invoke-Step -Label "Summarizing metrics" -Action {
        Invoke-ExternalCommand -FilePath "python" -Arguments @("scripts/summarize_metrics.py")
    }

    Invoke-Step -Label "Exporting thesis subsection" -Action {
        Invoke-ExternalCommand -FilePath "python" -Arguments @("scripts/export_thesis_section.py")
    }

    Invoke-Step -Label "Exporting thesis appendix" -Action {
        Invoke-ExternalCommand -FilePath "python" -Arguments @("scripts/export_full_thesis_appendix.py")
    }

    $reportPaths = @(
        (Join-Path $repoRoot "reports/metrics_vulnerable.csv"),
        (Join-Path $repoRoot "reports/metrics_patched.csv"),
        (Join-Path $repoRoot "reports/summary.md"),
        (Join-Path $repoRoot "reports/summary_by_mode.csv"),
        (Join-Path $repoRoot "reports/thesis_experiment_section.md"),
        (Join-Path $repoRoot "reports/thesis_appendix.md")
    )

    Write-Host ""
    Write-Host "Rebuild complete. Generated artifacts:"
    foreach ($path in $reportPaths) {
        Write-Host $path
    }
}
catch {
    [Console]::Error.WriteLine("Rebuild failed: " + $_.Exception.Message)
    $exitCode = 1
}
finally {
    if ($composeStarted) {
        try {
            Write-Host ""
            Write-Host "==> Stopping docker compose"
            Invoke-ExternalCommand -FilePath "docker" -Arguments @("compose", "down", "-v")
        }
        catch {
            Write-Warning ("docker compose down -v failed: " + $_.Exception.Message)
        }
    }
}

exit $exitCode
