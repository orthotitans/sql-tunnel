#Requires -Version 7.0
<#
.SYNOPSIS
    Cleanly uninstalls SQL Tunnel Gateway or Client Windows service and owned firewall rules.
.DESCRIPTION
    Stops and removes only the named SQL Tunnel SCM service, removes only installer-owned
    firewall rules matching 'SqlTunnel-<Role>-<InstanceId>-*', and removes the binary
    installation directory. By default, %ProgramData%\SqlTunnel\<Role> (configuration,
    state, diagnostic logs, audit logs, and rollback backups) is preserved unless -Purge
    is explicitly passed. Never removes certificates or shared trust roots.
.PARAMETER Role
    Service role to uninstall: Gateway or Client.
.PARAMETER InstanceId
    Lowercase ASCII instance identifier (defaults to 'default').
.PARAMETER ServiceName
    SCM service name. Defaults to SqlTunnelGateway or SqlTunnelClient (or with -<InstanceId>).
.PARAMETER InstallRoot
    Installation directory to remove. Defaults to "$env:ProgramFiles\SqlTunnel\<Role>" (or with -<InstanceId>).
.PARAMETER DataRoot
    Data directory preserved by default. Defaults to "$env:ProgramData\SqlTunnel\<Role>" (or with -<InstanceId>).
.PARAMETER Purge
    Explicitly removes DataRoot (settings, state, logs, audit, rollback backups) after confirmation.
.PARAMETER Force
    Suppresses interactive confirmation prompt when -Purge is specified.
.PARAMETER DryRun
    Prints the uninstall plan without mutating the system or requiring elevation.
.EXAMPLE
    pwsh -File scripts/uninstall/Uninstall-SqlTunnel.ps1 -Role Gateway -WhatIf
.EXAMPLE
    pwsh -File scripts/uninstall/Uninstall-SqlTunnel.ps1 -Role Client -Purge -Force
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('Gateway', 'Client')]
    [string]$Role,

    [ValidatePattern('^[a-z0-9][a-z0-9-]{0,31}$')]
    [string]$InstanceId = 'default',

    [string]$ServiceName,
    [string]$InstallRoot,
    [string]$DataRoot,
    [switch]$Purge,
    [switch]$Force,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Test-IsElevated {
    if (-not $IsWindows) { return $false }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not $IsWindows) {
    throw 'Uninstall-SqlTunnel.ps1 targets Windows hosts only.'
}

$IsSimulation = $DryRun.IsPresent -or $WhatIfPreference
$elevated = Test-IsElevated
if (-not $elevated -and -not $IsSimulation) {
    [Console]::Error.WriteLine('Administrator privileges are required to uninstall the SQL Tunnel Windows service. No changes were made.')
    exit 3
}

$suffix = if ($InstanceId -eq 'default') { '' } else { "-$InstanceId" }
if (-not $ServiceName) {
    $ServiceName = "SqlTunnel$Role$suffix"
}
if (-not $InstallRoot) {
    $InstallRoot = Join-Path $env:ProgramFiles "SqlTunnel\$Role$suffix"
}
if (-not $DataRoot) {
    $DataRoot = Join-Path $env:ProgramData "SqlTunnel\$Role$suffix"
}

$FirewallRulePrefix = "SqlTunnel-$Role-$InstanceId-"

Write-Host '=== SQL Tunnel Uninstall Plan ==='
Write-Host "  Role           : $Role"
Write-Host "  InstanceId     : $InstanceId"
Write-Host "  ServiceName    : $ServiceName"
Write-Host "  InstallRoot    : $InstallRoot"
Write-Host "  DataRoot       : $DataRoot ($(if ($Purge) { 'PURGE REQUESTED' } else { 'PRESERVED' }))"
Write-Host "  FirewallPrefix : $FirewallRulePrefix*"
Write-Host '  Certificates   : NEVER removed automatically'

if ($DryRun) {
    Write-Host '[DryRun] Validation succeeded. No system changes were made.'
    return
}

# 1. Stop and remove named SCM service
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne 'Stopped') {
        if ($PSCmdlet.ShouldProcess($ServiceName, 'Stop Windows service')) {
            Stop-Service -Name $ServiceName -Force -ErrorAction Stop
            $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
        }
    }
    if ($PSCmdlet.ShouldProcess($ServiceName, 'Delete Windows service from SCM')) {
        $out = & sc.exe delete $ServiceName 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "sc.exe delete '$ServiceName' failed ($LASTEXITCODE): $($out -join [Environment]::NewLine)"
        }
        Write-Host "Removed SCM service '$ServiceName'."
    }
}
else {
    Write-Host "SCM service '$ServiceName' not present; skipping service removal."
}

# 2. Remove only installer-owned firewall rules (SqlTunnel-<Role>-<InstanceId>-*)
$ownedRules = Get-NetFirewallRule -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -like "$FirewallRulePrefix*" -and $_.Name -like 'SqlTunnel-*' }

foreach ($rule in $ownedRules) {
    if ($PSCmdlet.ShouldProcess($rule.Name, 'Remove installer-owned firewall rule')) {
        Remove-NetFirewallRule -Name $rule.Name -ErrorAction Stop
        Write-Host "Removed owned firewall rule '$($rule.Name)'."
    }
}

# 3. Remove InstallRoot binaries
if (Test-Path -LiteralPath $InstallRoot) {
    if ($PSCmdlet.ShouldProcess($InstallRoot, 'Remove installed binaries directory')) {
        Remove-Item -LiteralPath $InstallRoot -Recurse -Force
        Write-Host "Removed binary directory '$InstallRoot'."
    }
}

# 4. Preserve DataRoot unless -Purge is explicitly passed
if ($Purge) {
    if (Test-Path -LiteralPath $DataRoot) {
        if ($Force -or $PSCmdlet.ShouldProcess($DataRoot, 'PURGE configuration, state, audit, and logs')) {
            Remove-Item -LiteralPath $DataRoot -Recurse -Force
            Write-Host "Purged data directory '$DataRoot'."
        }
    }
}
else {
    Write-Host "Preserved configuration, audit, and logs at '$DataRoot' (pass -Purge to delete)."
}

Write-Host 'Note: Windows certificate stores and shared trust roots were left untouched.'
