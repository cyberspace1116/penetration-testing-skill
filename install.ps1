param(
    [switch]$All,
    [string]$Project = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = $PSScriptRoot
$SkillSource = Join-Path $RepoRoot "skills\penetration-testing"
$AdaptersDir = Join-Path $RepoRoot "adapters"

if (-not (Test-Path $SkillSource)) {
    throw "Source skill directory not found: $SkillSource"
}

function Copy-SkillFolder {
    param([string]$TargetSkillsRoot, [string]$Label)
    New-Item -ItemType Directory -Path $TargetSkillsRoot -Force | Out-Null
    $Dest = Join-Path $TargetSkillsRoot "penetration-testing"
    if (Test-Path $Dest) {
        Remove-Item -Path $Dest -Recurse -Force
    }
    Copy-Item -Path $SkillSource -Destination $Dest -Recurse -Force
    Write-Host "[OK] Installed ($Label) -> $Dest" -ForegroundColor Green
}

if ($Project) {
    $ProjectPath = (Resolve-Path $Project).Path
    Write-Host "Installing penetration-testing skill + IDE adapters into project: $ProjectPath" -ForegroundColor Cyan

    Copy-SkillFolder -TargetSkillsRoot (Join-Path $ProjectPath ".agents\skills") -Label "Universal .agents/skills"

    $RuleMappings = @(
        @{ Src = Join-Path $AdaptersDir "cursor\penetration-testing.mdc";               Dst = Join-Path $ProjectPath ".cursor\rules\penetration-testing.mdc";               Label = "Cursor" },
        @{ Src = Join-Path $AdaptersDir "windsurf\penetration-testing.md";               Dst = Join-Path $ProjectPath ".windsurf\rules\penetration-testing.md";             Label = "Windsurf" },
        @{ Src = Join-Path $AdaptersDir "copilot\penetration-testing.instructions.md";   Dst = Join-Path $ProjectPath ".github\instructions\penetration-testing.instructions.md"; Label = "GitHub Copilot" },
        @{ Src = Join-Path $AdaptersDir "AGENTS.md";                                     Dst = Join-Path $ProjectPath ".clinerules\penetration-testing.md";                 Label = "Cline" },
        @{ Src = Join-Path $AdaptersDir "AGENTS.md";                                     Dst = Join-Path $ProjectPath ".roo\rules\penetration-testing.md";                 Label = "Roo Code" }
    )

    foreach ($Map in $RuleMappings) {
        $ParentDir = Split-Path $Map.Dst -Parent
        New-Item -ItemType Directory -Path $ParentDir -Force | Out-Null
        Copy-Item -Path $Map.Src -Destination $Map.Dst -Force
        Write-Host "[OK] Adapter ($($Map.Label)) -> $($Map.Dst)" -ForegroundColor Green
    }

    $RootAgentsMd = Join-Path $ProjectPath "AGENTS.md"
    if (-not (Test-Path $RootAgentsMd)) {
        Copy-Item -Path (Join-Path $AdaptersDir "AGENTS.md") -Destination $RootAgentsMd -Force
        Write-Host "[OK] Created root AGENTS.md -> $RootAgentsMd" -ForegroundColor Green
    } else {
        Write-Host "[SKIP] Root AGENTS.md already exists (preserved)." -ForegroundColor Yellow
    }
    exit 0
}

# Global installation across supported AI IDEs and CLI agents
$GlobalTargets = @(
    @{ Label = "Antigravity";         Detect = $null;                                          Path = "$env:USERPROFILE\.gemini\config\skills" },
    @{ Label = "Claude Code";         Detect = $null;                                          Path = "$env:USERPROFILE\.claude\skills" },
    @{ Label = "Universal (.agents)"; Detect = $null;                                          Path = "$env:USERPROFILE\.agents\skills" },
    @{ Label = "Cursor";              Detect = "$env:USERPROFILE\.cursor";                     Path = "$env:USERPROFILE\.cursor\skills" },
    @{ Label = "Codex CLI";           Detect = "$env:USERPROFILE\.codex";                      Path = "$env:USERPROFILE\.codex\skills" },
    @{ Label = "Windsurf";            Detect = "$env:USERPROFILE\.codeium\windsurf";           Path = "$env:USERPROFILE\.codeium\windsurf\skills" },
    @{ Label = "Roo Code";            Detect = "$env:USERPROFILE\.roo";                        Path = "$env:USERPROFILE\.roo\skills" },
    @{ Label = "Cline";               Detect = "$env:USERPROFILE\.cline";                      Path = "$env:USERPROFILE\.cline\skills" },
    @{ Label = "OpenCode";            Detect = "$env:USERPROFILE\.config\opencode";            Path = "$env:USERPROFILE\.config\opencode\skills" }
)

foreach ($Target in $GlobalTargets) {
    if ($All -or ($null -eq $Target.Detect) -or (Test-Path $Target.Detect)) {
        Copy-SkillFolder -TargetSkillsRoot $Target.Path -Label $Target.Label
    } else {
        Write-Host "[SKIP] $($Target.Label) not detected (pass -All to force)" -ForegroundColor DarkGray
    }
}
