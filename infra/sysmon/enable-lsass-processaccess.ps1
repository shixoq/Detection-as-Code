<#
.SYNOPSIS
  Adds a ProcessAccess rule for lsass.exe to a copy of a Sysmon configuration file.

.DESCRIPTION
  The SwiftOnSecurity configuration ships with an empty ProcessAccess "include" block, so Sysmon never writes
  event 10 (process access). This script replaces that block in a copy of the configuration with the rule from
  processaccess-lsass.xml. It does not change the source file or the running Sysmon.
  Apply the result yourself after reviewing it:  Sysmon64.exe -c <Output>

.EXAMPLE
  .\enable-lsass-processaccess.ps1 -Source C:\Tools\sysmonconfig-export.xml -Output C:\Tools\sysmon-lsass.xml
#>
param(
    [Parameter(Mandatory = $true)][string]$Source,
    [Parameter(Mandatory = $true)][string]$Output
)

$ErrorActionPreference = 'Stop'

$text = [IO.File]::ReadAllText($Source)
$pattern = '(?s)<ProcessAccess onmatch="include">.*?</ProcessAccess>'
$found = [regex]::Matches($text, $pattern)
if ($found.Count -ne 1) {
    throw "Expected exactly one ProcessAccess include block, found $($found.Count). Edit the file by hand using processaccess-lsass.xml."
}

$block = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'processaccess-lsass.xml')).Trim()
$evaluator = [System.Text.RegularExpressions.MatchEvaluator] { param($m) $block }
$result = [regex]::Replace($text, $pattern, $evaluator)

if ($result -eq $text) { throw 'The configuration did not change.' }
[IO.File]::WriteAllText($Output, $result, (New-Object System.Text.UTF8Encoding($false)))
Write-Output "Written: $Output"
Write-Output 'Review the difference, keep a copy of the current configuration, then apply with: Sysmon64.exe -c <Output>'
