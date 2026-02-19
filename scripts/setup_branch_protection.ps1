param(
    [string]$Branch = "main",
    [string]$RequiredCheck = "pytest"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Require-Env([string]$Name) {
    $Value = [Environment]::GetEnvironmentVariable($Name)
    if ([string]::IsNullOrWhiteSpace($Value)) {
        throw "Missing required environment variable: $Name"
    }
    return $Value
}

try {
    $token = Require-Env "GITHUB_TOKEN"
    $owner = Require-Env "GITHUB_OWNER"
    $repo = Require-Env "GITHUB_REPO"
} catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    Write-Host "Set env vars and run again:" -ForegroundColor Yellow
    Write-Host '$env:GITHUB_TOKEN="<token-with-repo-admin-or-maintain-rights>"'
    Write-Host '$env:GITHUB_OWNER="<org-or-user>"'
    Write-Host '$env:GITHUB_REPO="<repo-name>"'
    exit 1
}

$uri = "https://api.github.com/repos/$owner/$repo/branches/$Branch/protection"
$headers = @{
    Authorization = "Bearer $token"
    Accept = "application/vnd.github+json"
    "X-GitHub-Api-Version" = "2022-11-28"
}

$body = @{
    required_status_checks = @{
        strict = $true
        contexts = @($RequiredCheck)
    }
    enforce_admins = $false
    required_pull_request_reviews = @{
        dismiss_stale_reviews = $false
        require_code_owner_reviews = $true
        required_approving_review_count = 1
    }
    restrictions = $null
    required_linear_history = $false
    allow_force_pushes = $false
    allow_deletions = $false
    block_creations = $false
    required_conversation_resolution = $true
    lock_branch = $false
    allow_fork_syncing = $true
}

try {
    $response = Invoke-RestMethod -Method Put -Uri $uri -Headers $headers -Body ($body | ConvertTo-Json -Depth 10)
    Write-Host "Branch protection configured for $owner/$repo:$Branch" -ForegroundColor Green
    Write-Host "Required status checks: $($response.required_status_checks.contexts -join ', ')"
    Write-Host "Required approvals: $($response.required_pull_request_reviews.required_approving_review_count)"
} catch {
    Write-Host "Failed to configure branch protection: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "Check:" -ForegroundColor Yellow
    Write-Host "1) Token permissions (repo admin/maintain + admin:repo_hook if needed)"
    Write-Host "2) Repository values: GITHUB_OWNER/GITHUB_REPO"
    Write-Host "3) Existing check name matches '$RequiredCheck'"
    exit 1
}
