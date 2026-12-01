<#
.SYNOPSIS
    One-click installer/uninstaller for AI4FPV MCP Server and rtl-fpv-workflow Skill.
.EXAMPLE
    .\scripts\install_ai4fpv.ps1 -Target copilot -Verify
.EXAMPLE
    .\scripts\install_ai4fpv.ps1 -Target project -ProjectDir C:\work\MyRTL -Verify
.EXAMPLE
    .\scripts\install_ai4fpv.ps1 -Target claude -InstallEditable -OssCadDir C:\tools\oss-cad-suite -Verify
.EXAMPLE
    .\scripts\install_ai4fpv.ps1 -Target copilot -DryRun
.EXAMPLE
    .\scripts\install_ai4fpv.ps1 -Target copilot -Uninstall
#>
[CmdletBinding()]
param(
    [ValidateSet("copilot", "claude", "project", "custom")]
    [string]$Target = "copilot",

    [string]$ProjectDir = "",
    [string]$SkillDir = "",
    [string]$McpConfig = "",

    [ValidateSet("auto", "junction", "copy")]
    [string]$LinkMode = "auto",

    [string]$PythonExe = "",
    [string]$OssCadDir = "",
    [switch]$InstallEditable,
    [switch]$SkipSkill,
    [switch]$SkipMcp,
    [switch]$Verify,
    [switch]$Uninstall,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

if (-not $PythonExe) {
    $pyCmd = Get-Command python -ErrorAction SilentlyContinue
    if (-not $pyCmd) {
        throw "Python executable not found in PATH. Pass -PythonExe <path>."
    }
    $PythonExe = $pyCmd.Source
}

$argsList = @("-m", "fpv_mcp.installer", "--target", $Target, "--link-mode", $LinkMode, "--python", $PythonExe)
if ($ProjectDir) { $argsList += @("--project-dir", $ProjectDir) }
if ($SkillDir) { $argsList += @("--skill-dir", $SkillDir) }
if ($McpConfig) { $argsList += @("--mcp-config", $McpConfig) }
if ($OssCadDir) { $argsList += @("--oss-cad-dir", $OssCadDir) }
if ($InstallEditable) { $argsList += "--install-editable" }
if ($SkipSkill) { $argsList += "--skip-skill" }
if ($SkipMcp) { $argsList += "--skip-mcp" }
if ($Verify) { $argsList += "--verify" }
if ($Uninstall) { $argsList += "--uninstall" }
if ($DryRun) { $argsList += "--dry-run" }

$prevPythonPath = $env:PYTHONPATH
$env:PYTHONPATH = $RepoRoot
try {
    & $PythonExe @argsList
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
}
finally {
    $env:PYTHONPATH = $prevPythonPath
}
