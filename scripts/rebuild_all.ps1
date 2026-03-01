param(
    [switch]$SkipDocker,
    [switch]$NoCleanup,
    [ValidateRange(1, 1000000)]
    [int]$Episodes = 50
)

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

function Assert-FileExists {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    if (-not (Test-Path $Path)) {
        throw $Message
    }
}

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
$composeStarted = $false
$keepComposeRunning = $false
$exitCode = 0

try {
    Set-Location $repoRoot

    if (-not (Test-Path (Join-Path $repoRoot "docker-compose.yml"))) {
        throw "docker-compose.yml was not found in the repository root: $repoRoot"
    }

    Invoke-Step -Label "Checking prerequisites" -Action {
        Assert-CommandAvailable -Name "python"
        Invoke-ExternalCommand -FilePath "python" -Arguments @("--version")
        if (-not $SkipDocker) {
            Assert-CommandAvailable -Name "docker"
            Invoke-ExternalCommand -FilePath "docker" -Arguments @("--version")
            Invoke-ExternalCommand -FilePath "docker" -Arguments @("compose", "version")
        }
    }

    if (-not $SkipDocker) {
        Invoke-Step -Label "Starting docker compose" -Action {
            Invoke-ExternalCommand -FilePath "docker" -Arguments @("compose", "up", "-d", "--build")
        }
        $composeStarted = $true

        Invoke-Step -Label "Running experiments" -Action {
            Invoke-ExternalCommand -FilePath "python" -Arguments @("scripts/run_experiments.py", "--mode", "all", "--episodes", "$Episodes")
        }
    }
    else {
        Write-Host ""
        Write-Host "SkipDocker is enabled; Episodes=$Episodes is ignored because experiments are not re-run."
        if ($NoCleanup) {
            Write-Host "SkipDocker is enabled; NoCleanup is not applicable because docker compose is not started."
        }

        Invoke-Step -Label "Checking existing metrics artifacts" -Action {
            Assert-FileExists `
                -Path (Join-Path $repoRoot "reports/metrics_vulnerable.csv") `
                -Message "Missing reports/metrics_vulnerable.csv. Run ./scripts/rebuild_all.ps1 without -SkipDocker on a machine with Docker."
            Assert-FileExists `
                -Path (Join-Path $repoRoot "reports/metrics_patched.csv") `
                -Message "Missing reports/metrics_patched.csv. Run ./scripts/rebuild_all.ps1 without -SkipDocker on a machine with Docker."
        }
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

    if (-not $SkipDocker -and $NoCleanup) {
        $keepComposeRunning = $true
        Write-Host ""
        Write-Host "NoCleanup is enabled; docker compose will remain running."
        Write-Host "To stop it manually later, run: docker compose down -v"
    }
}
catch {
    [Console]::Error.WriteLine("Rebuild failed: " + $_.Exception.Message)
    if (-not $SkipDocker -and $NoCleanup) {
        [Console]::Error.WriteLine("If you need to stop containers manually, run: docker compose down -v")
    }
    $exitCode = 1
}
finally {
    if ($composeStarted -and -not $keepComposeRunning) {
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
