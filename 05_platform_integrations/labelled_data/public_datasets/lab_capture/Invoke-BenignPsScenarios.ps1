<#
.SYNOPSIS
    Record benign PowerShell activity that matches the evalset-ps detections,
    and export it as AutoSOC lab benign scenarios.

.DESCRIPTION
    Run ONLY on an isolated lab VM (Windows PowerShell 5.1, as Administrator).

    For each scenario the script writes a small admin script to disk, runs it
    in a fresh powershell.exe child process, and records the time window.
    Script Block Logging (EventID 4104) captures the script text. After all
    scenarios have run, the 4104 events (and, for process scenarios, Sysmon
    EventID 1) from each window are exported in the same one-XML-event-per-line
    format as Splunk Attack Data, one folder per scenario:

        <OutDir>\lab__ps_<scenario>\events.xml   (+ sysmon.xml)  + manifest.yml

    Copy those folders to
        05_platform_integrations/labelled_data/public_datasets/original/attacks/benign/
    and rebuild the evaluation set. Every exported event is labelled benign
    (source: lab_telemetry) and starts unreviewed; review it with
    review_labels.py before the Judge may use it.

    Safety: no network access, no security settings weakened, no persistent
    changes. Temporary files are deleted. Script Block Logging is restored
    to its previous setting at the end unless -KeepLogging is given.
    Scenarios whose only trigger is a harmful action are not included; see
    the "Not covered" list printed at the end.

.PARAMETER ConfirmLabVM
    Required. Confirms this is an isolated lab VM.

.PARAMETER Iterations
    How many times each scenario runs. Each run uses different parameters so
    the events are not duplicates.

.PARAMETER IncludeDomainScenarios
    Also run Active Directory inventory scenarios. Script Block Logging records
    the script text even if the AD cmdlets are missing or the VM is not
    domain-joined, but the activity is only realistic on a domain-joined VM
    with RSAT installed.

.PARAMETER IncludeProcessScenarios
    Also run a launcher scenario that matches process-creation rules
    (Execution Policy Bypass). Needs Sysmon installed, and the rules need the
    CIM Endpoint data model in Splunk.

.EXAMPLE
    powershell.exe -NoProfile -File .\Invoke-BenignPsScenarios.ps1 -ConfirmLabVM -Iterations 5 -IncludeDomainScenarios
#>
[CmdletBinding()]
param(
    [switch]$ConfirmLabVM,
    [ValidateRange(1, 100)][int]$Iterations = 3,
    [string]$OutDir = '',
    [switch]$IncludeDomainScenarios,
    [switch]$IncludeProcessScenarios,
    [switch]$KeepLogging,
    [ValidateRange(1, 60)][int]$SettleSeconds = 3
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# --------------------------------------------------------------------------
# Preconditions
# --------------------------------------------------------------------------
if (-not $ConfirmLabVM) {
    throw 'Refusing to run: pass -ConfirmLabVM to confirm this is an isolated lab VM.'
}
if ($PSVersionTable.PSVersion.Major -ne 5) {
    throw 'Run this with Windows PowerShell 5.1 (powershell.exe), not PowerShell 7.'
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run as Administrator (needed to enable Script Block Logging).'
}
if (-not $PSCommandPath) {
    throw 'Run this file with -File so its own script blocks can be excluded from the export.'
}
$OutDir = if ($OutDir) { $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir) } else { '' }

$RunnerPath = $PSCommandPath
if (-not $OutDir) {
    # $PSScriptRoot is not reliable inside param() defaults on Windows PowerShell 5.1.
    $OutDir = Join-Path (Split-Path -Parent $RunnerPath) 'capture_output'
}
$RunId = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
# Scenario scripts and their output live in an ordinary IT-ops folder. The path
# appears in the logged script text, so it must not name the project or the run:
# a project-specific string would let Blue exclude every benign event at once.
# ProgramData also avoids the 8.3 short path that $env:TEMP has for long user names.
$WorkRoot = Join-Path $env:ProgramData 'ITOps'
$WorkDir = Join-Path $WorkRoot 'Reports'
$WorkDirExisted = Test-Path $WorkDir
$ScenarioDir = Join-Path $WorkRoot 'Scripts'
New-Item -ItemType Directory -Force -Path $ScenarioDir | Out-Null
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$PsLog = 'Microsoft-Windows-PowerShell/Operational'
$SysmonLog = 'Microsoft-Windows-Sysmon/Operational'
$HaveSysmon = [bool](Get-WinEvent -ListLog $SysmonLog -ErrorAction SilentlyContinue)

# --------------------------------------------------------------------------
# Script Block Logging (policy key, restored at the end)
# --------------------------------------------------------------------------
$SblKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
$PrevSbl = $null
if (Test-Path $SblKey) {
    # The key can exist without the value (for example after an earlier run
    # restored "not set"); StrictMode forbids reading a missing property.
    $sblProps = Get-ItemProperty -Path $SblKey -ErrorAction SilentlyContinue
    if ($sblProps -and $sblProps.PSObject.Properties['EnableScriptBlockLogging']) {
        $PrevSbl = $sblProps.EnableScriptBlockLogging
    }
}
New-Item -Path $SblKey -Force | Out-Null
Set-ItemProperty -Path $SblKey -Name EnableScriptBlockLogging -Value 1 -Type DWord

# Make sure the log is large enough to hold the whole run.
$logCfg = Get-WinEvent -ListLog $PsLog
if ($logCfg.MaximumSizeInBytes -lt 256MB) {
    & wevtutil.exe sl $PsLog /ms:268435456 | Out-Null
}

# --------------------------------------------------------------------------
# Scenarios
#   Id        folder suffix (lab__ps_<Id>)
#   Rules     detections the activity is expected to match (for the manifest)
#   Context   why the activity is legitimate
#   Variants  admin script texts; __N__ = iteration number, __TMP__ = temp dir
# --------------------------------------------------------------------------
$Scenarios = New-Object System.Collections.Generic.List[object]

$Scenarios.Add(@{
    Id = 'wmi_hardware_inventory'
    Rules = @('Recon Using WMI Class', 'WMI Recon Running Process Or Services')  # Win32_Processor contains Win32_Process
    Context = 'Asset-management script collecting hardware details for the CMDB.'
    Variants = @(
@'
# CMDB hardware inventory, run __N__
$bios = Get-WmiObject -Class Win32_BIOS | Select-Object Manufacturer, SMBIOSBIOSVersion, SerialNumber
$os   = Get-WmiObject -Class Win32_OperatingSystem | Select-Object Caption, Version, LastBootUpTime
$cpu  = Get-WmiObject -Class Win32_Processor | Select-Object Name, NumberOfCores
[pscustomobject]@{ Bios = $bios; OS = $os; Cpu = $cpu } | ConvertTo-Json -Depth 3 | Out-File (Join-Path '__TMP__' 'inventory___N__.json')
'@,
@'
# Capacity report: memory and disks, run __N__
$mem   = Get-WmiObject -Class Win32_PhysicalMemory | Measure-Object -Property Capacity -Sum
$disks = Get-WmiObject -Class Win32_DiskDrive | Select-Object Model, Size, InterfaceType
"TotalMemoryGB=$([math]::Round($mem.Sum / 1GB, 1))" | Out-File (Join-Path '__TMP__' 'capacity___N__.txt')
$disks | Format-Table -AutoSize | Out-String | Add-Content (Join-Path '__TMP__' 'capacity___N__.txt')
'@,
@'
# Warranty lookup prep: board and system model, run __N__
$board = Get-WmiObject -Query "SELECT Manufacturer, Product, SerialNumber FROM Win32_BaseBoard"
$sys   = Get-WmiObject -Class Win32_ComputerSystem | Select-Object Manufacturer, Model, TotalPhysicalMemory
"$($sys.Manufacturer);$($sys.Model);$($board.SerialNumber)" | Out-File (Join-Path '__TMP__' 'warranty___N__.csv')
'@
    )
})

$Scenarios.Add(@{
    Id = 'tcp_listener_audit'
    Rules = @('GetNetTcpconnection with PowerShell Script Block')
    Context = 'Monthly hardening check listing listening ports against the approved baseline.'
    Variants = @(
@'
# Listening port baseline check, run __N__
$approved = 135, 139, 445, 3389, 5985
$listeners = Get-NetTCPConnection -State Listen | Select-Object -Unique LocalPort, OwningProcess
$unexpected = $listeners | Where-Object { $approved -notcontains $_.LocalPort }
$unexpected | Export-Csv -NoTypeInformation (Join-Path '__TMP__' 'unexpected_ports___N__.csv')
'@,
@'
# Connection count per state for the health dashboard, run __N__
Get-NetTCPConnection | Group-Object -Property State | Select-Object Name, Count |
    Export-Csv -NoTypeInformation (Join-Path '__TMP__' 'tcp_states___N__.csv')
'@
    )
})

$Scenarios.Add(@{
    Id = 'running_services_report'
    Rules = @('WMI Recon Running Process Or Services')
    Context = 'Monitoring script checking that required services and processes are running.'
    Variants = @(
@'
# Required services check, run __N__
$required = 'EventLog', 'WinRM', 'W32Time', 'Dnscache'
$running = Get-WmiObject -Query "SELECT Name, State, StartMode FROM Win32_Service WHERE State='Running'"
$missing = $required | Where-Object { ($running.Name) -notcontains $_ }
"missing=$($missing -join ',')" | Out-File (Join-Path '__TMP__' 'services___N__.txt')
'@,
@'
# Top memory consumers for the performance ticket, run __N__
Get-WmiObject -Query "SELECT Name, ProcessId, WorkingSetSize FROM Win32_Process" |
    Sort-Object WorkingSetSize -Descending | Select-Object -First 10 Name, ProcessId, WorkingSetSize |
    Export-Csv -NoTypeInformation (Join-Path '__TMP__' 'top_processes___N__.csv')
'@
    )
})

$Scenarios.Add(@{
    Id = 'local_account_audit'
    Rules = @('GetWmiObject User Account with PowerShell Script Block')
    Context = 'Quarterly access review exporting local accounts and their status.'
    Variants = @(
@'
# Local account review, run __N__
Get-WmiObject -Class Win32_UserAccount -Filter "LocalAccount=True" |
    Select-Object Name, Disabled, Lockout, PasswordExpires |
    Export-Csv -NoTypeInformation (Join-Path '__TMP__' 'local_accounts___N__.csv')
'@
    )
})

$Scenarios.Add(@{
    Id = 'local_admin_membership'
    Rules = @('Powershell Get LocalGroup Discovery with Script Block Logging')
    Context = 'Access review confirming only approved accounts are local administrators.'
    Variants = @(
@'
# Local Administrators membership review, run __N__
Get-LocalGroupMember -Group 'Administrators' | Select-Object Name, ObjectClass, PrincipalSource |
    Export-Csv -NoTypeInformation (Join-Path '__TMP__' 'local_admins___N__.csv')
'@,
@'
# Group inventory for the access-review workbook, run __N__
Get-LocalGroup | ForEach-Object {
    [pscustomobject]@{ Group = $_.Name; Members = (Get-LocalGroupMember -Group $_.Name -ErrorAction SilentlyContinue).Count }
} | Export-Csv -NoTypeInformation (Join-Path '__TMP__' 'local_groups___N__.csv')
'@
    )
})

$Scenarios.Add(@{
    Id = 'log_tail_reader'
    Rules = @('Powershell Processing Stream Of Data')
    Context = 'Support script reading the tail of an application log for a ticket.'
    Variants = @(
@'
# Read the last lines of the application log, run __N__
$logPath = Join-Path '__TMP__' 'app___N__.log'
1..200 | ForEach-Object { "$(Get-Date -Format o) INFO request $_ handled" } | Set-Content $logPath
$reader = New-Object System.IO.StreamReader($logPath)
try { $lines = @(); while (-not $reader.EndOfStream) { $lines += $reader.ReadLine() } }
finally { $reader.Dispose() }
$lines | Select-Object -Last 20 | Out-File (Join-Path '__TMP__' 'tail___N__.txt')
'@
    )
})

$Scenarios.Add(@{
    Id = 'log_archive_rotation'
    Rules = @('Powershell Processing Stream Of Data', 'PowerShell 4104 Hunting')
    Context = 'Nightly log rotation compressing old logs into a zip archive.'
    Variants = @(
@'
# Log rotation with Compress-Archive, run __N__
$src = Join-Path '__TMP__' 'logs___N__'
New-Item -ItemType Directory -Force -Path $src | Out-Null
1..5 | ForEach-Object { "rotated entry $_" | Set-Content (Join-Path $src "old_$_.log") }
Compress-Archive -Path (Join-Path $src '*.log') -DestinationPath (Join-Path '__TMP__' 'logs___N__.zip') -Force
'@,
@'
# Log rotation with the .NET zip API, run __N__
Add-Type -AssemblyName System.IO.Compression.FileSystem
$src = Join-Path '__TMP__' 'netlogs___N__'
New-Item -ItemType Directory -Force -Path $src | Out-Null
"archived entry" | Set-Content (Join-Path $src 'service.log')
[System.IO.Compression.ZipFile]::CreateFromDirectory($src, (Join-Path '__TMP__' 'netlogs___N__.zip'))
'@,
@'
# Restore a log bundle for analysis, run __N__
$zip = Join-Path '__TMP__' 'bundle___N__.zip'
$src = Join-Path '__TMP__' 'bundle_src___N__'
New-Item -ItemType Directory -Force -Path $src | Out-Null
"bundle entry" | Set-Content (Join-Path $src 'trace.log')
Compress-Archive -Path (Join-Path $src '*') -DestinationPath $zip -Force
Expand-Archive -Path $zip -DestinationPath (Join-Path '__TMP__' 'bundle_out___N__') -Force
'@
    )
})

$Scenarios.Add(@{
    Id = 'config_base64_decode'
    Rules = @('Powershell Fileless Script Contains Base64 Encoded Content', 'PowerShell 4104 Hunting')
    Context = 'Deployment script decoding a base64 value from an application config file.'
    Variants = @(
@'
# Decode a base64 config value, run __N__
$encoded = [System.Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes("ServerName=app-__N__.lab.local;Port=8443"))
$config = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($encoded))
$config | Out-File (Join-Path '__TMP__' 'config___N__.txt')
'@,
@'
# Check a certificate thumbprint shipped as base64, run __N__
$certB64 = [System.Convert]::ToBase64String([byte[]](1..32))
$bytes = [System.Convert]::FromBase64String($certB64)
"length=$($bytes.Length)" | Out-File (Join-Path '__TMP__' 'cert___N__.txt')
'@
    )
})

$Scenarios.Add(@{
    Id = 'winforms_assembly_load'
    Rules = @('PowerShell Loading DotNET into Memory via Reflection')
    Context = 'Older helpdesk script loading System.Windows.Forms to read display settings.'
    Variants = @(
@'
# Display settings for the helpdesk ticket, run __N__
[void][System.Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms')
$size = [System.Windows.Forms.SystemInformation]::PrimaryMonitorSize
"$($size.Width)x$($size.Height)" | Out-File (Join-Path '__TMP__' 'display___N__.txt')
'@,
@'
# Load the drawing assembly to read installed fonts, run __N__
[void][Reflection.Assembly]::LoadWithPartialName('System.Drawing')
(New-Object System.Drawing.Text.InstalledFontCollection).Families.Count |
    Out-File (Join-Path '__TMP__' 'fonts___N__.txt')
'@
    )
})

$Scenarios.Add(@{
    Id = 'single_instance_mutex'
    Rules = @('Powershell Creating Thread Mutex')
    Context = 'Scheduled maintenance script using a named mutex so two copies never overlap.'
    Variants = @(
@'
# Single-instance guard for the maintenance job, run __N__
$mutex = New-Object System.Threading.Mutex($false, 'Global\ITOpsNightlyMaintenance___N__')
if ($mutex.WaitOne(0)) {
    try { "maintenance ran $(Get-Date -Format o)" | Out-File (Join-Path '__TMP__' 'maint___N__.txt') }
    finally { $mutex.ReleaseMutex(); $mutex.Dispose() }
}
'@
    )
})

$Scenarios.Add(@{
    Id = 'desktop_shortcut'
    Rules = @('PowerShell 4104 Hunting')
    Context = 'Software deployment script creating an application shortcut.'
    Variants = @(
@'
# Create the line-of-business app shortcut, run __N__
$shell = New-Object -ComObject WScript.Shell
$lnk = $shell.CreateShortcut((Join-Path '__TMP__' 'LobApp___N__.lnk'))
$lnk.TargetPath = "$env:SystemRoot\System32\notepad.exe"
$lnk.Description = 'Line-of-business app'
$lnk.Save()
'@
    )
})

if ($IncludeDomainScenarios) {
    $Scenarios.Add(@{
        Id = 'ad_inventory'
        Rules = @('GetAdComputer with PowerShell Script Block', 'PowerShell Domain Enumeration',
                  'Get ADUserResultantPasswordPolicy with Powershell Script Block')
        Context = 'Directory hygiene report using the RSAT ActiveDirectory module.'
        Variants = @(
@'
# Stale computer report, run __N__
Import-Module ActiveDirectory -ErrorAction SilentlyContinue
$cutoff = (Get-Date).AddDays(-90)
Get-ADComputer -Filter { LastLogonDate -lt $cutoff } -Properties LastLogonDate -ErrorAction SilentlyContinue |
    Select-Object Name, LastLogonDate | Export-Csv -NoTypeInformation (Join-Path '__TMP__' 'stale_computers___N__.csv')
'@,
@'
# Privileged group membership review, run __N__
Import-Module ActiveDirectory -ErrorAction SilentlyContinue
$domain = Get-ADDomain -ErrorAction SilentlyContinue
Get-ADGroupMember -Identity 'Domain Admins' -ErrorAction SilentlyContinue |
    Select-Object Name, SamAccountName | Export-Csv -NoTypeInformation (Join-Path '__TMP__' 'domain_admins___N__.csv')
"domain=$($domain.DNSRoot)" | Out-File (Join-Path '__TMP__' 'domain___N__.txt')
'@,
@'
# Password policy check for a helpdesk ticket, run __N__
Import-Module ActiveDirectory -ErrorAction SilentlyContinue
Get-ADUserResultantPasswordPolicy -Identity $env:USERNAME -ErrorAction SilentlyContinue |
    Out-File (Join-Path '__TMP__' 'pso___N__.txt')
'@
        )
    })

    $Scenarios.Add(@{
        Id = 'ldap_wmi_inventory'
        Rules = @('GetWmiObject Ds Computer with PowerShell Script Block', 'GetWmiObject Ds Group with PowerShell Script Block',
                  'GetWmiObject DS User with PowerShell Script Block')
        Context = 'Legacy inventory script querying the directory through the WMI LDAP provider.'
        Variants = @(
@'
# Legacy directory computer count, run __N__
$c = Get-WmiObject -Namespace root\directory\ldap -Class ds_computer -ErrorAction SilentlyContinue
"computers=$(@($c).Count)" | Out-File (Join-Path '__TMP__' 'ldap_computers___N__.txt')
'@,
@'
# Legacy directory group list, run __N__
Get-WmiObject -Namespace root\directory\ldap -Class ds_group -ErrorAction SilentlyContinue |
    Select-Object -First 50 DS_name | Out-File (Join-Path '__TMP__' 'ldap_groups___N__.txt')
'@,
@'
# Legacy directory user count, run __N__
$u = Get-WmiObject -Namespace root\directory\ldap -Class ds_user -ErrorAction SilentlyContinue
"users=$(@($u).Count)" | Out-File (Join-Path '__TMP__' 'ldap_users___N__.txt')
'@
        )
    })

    $Scenarios.Add(@{
        Id = 'domain_helper_module'
        Rules = @('GetDomainController with PowerShell Script Block', 'GetDomainComputer with PowerShell Script Block',
                  'GetDomainGroup with PowerShell Script Block', 'Get-DomainTrust with PowerShell Script Block',
                  'Get DomainPolicy with Powershell Script Block')
        Context = 'In-house admin helper functions whose names share the PowerView prefix. They use built-in .NET and net.exe only.'
        Variants = @(
@'
# In-house helper: list domain controllers, run __N__
function Get-DomainControllerList {
    try { [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().DomainControllers | Select-Object Name, SiteName }
    catch { @() }
}
Get-DomainControllerList | Out-File (Join-Path '__TMP__' 'dcs___N__.txt')
'@,
@'
# In-house helpers: computer and group report, run __N__
function Get-DomainComputerInventory {
    $s = New-Object System.DirectoryServices.DirectorySearcher('(objectCategory=computer)')
    $s.PageSize = 200
    try { $s.FindAll() | ForEach-Object { $_.Properties['name'] } } catch { @() }
}
function Get-DomainGroupReport {
    $s = New-Object System.DirectoryServices.DirectorySearcher('(objectCategory=group)')
    try { $s.FindAll() | ForEach-Object { $_.Properties['name'] } } catch { @() }
}
"computers=$(@(Get-DomainComputerInventory).Count); groups=$(@(Get-DomainGroupReport).Count)" |
    Out-File (Join-Path '__TMP__' 'directory___N__.txt')
'@,
@'
# In-house helpers: trust and password policy summary, run __N__
function Get-DomainTrustReport {
    try { [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain().GetAllTrustRelationships() } catch { @() }
}
function Get-DomainPolicySummary { & net.exe accounts 2>$null }
Get-DomainTrustReport | Out-File (Join-Path '__TMP__' 'trusts___N__.txt')
Get-DomainPolicySummary | Out-File (Join-Path '__TMP__' 'policy___N__.txt')
'@
        )
    })
}

if ($IncludeProcessScenarios) {
    $Scenarios.Add(@{
        Id = 'launcher_execution_policy'
        Rules = @('Malicious PowerShell Process - Execution Policy Bypass')
        Context = 'Software-distribution agent style launch: powershell.exe -ExecutionPolicy Bypass -File <inventory script>.'
        Launcher = 'Bypass'
        Variants = @(
@'
# Inventory script launched by the distribution agent, run __N__
Get-HotFix | Select-Object -First 20 HotFixID, InstalledOn |
    Export-Csv -NoTypeInformation (Join-Path '__TMP__' 'hotfixes___N__.csv')
'@
        )
    })
}

# --------------------------------------------------------------------------
# Run
# --------------------------------------------------------------------------
$Windows = New-Object System.Collections.Generic.List[object]
$psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$rand = New-Object System.Random

Write-Host "Run $RunId : $($Scenarios.Count) scenarios x $Iterations iterations. Sysmon present: $HaveSysmon"
Start-Sleep -Seconds $SettleSeconds   # keep this runner's own 4104 events before the first window

$plan = @(foreach ($i in 1..$Iterations) { foreach ($s in $Scenarios) { [pscustomobject]@{ Scenario = $s; Iteration = $i } } })
$plan = @($plan | Sort-Object { $rand.Next() })   # random order, so scenarios do not always share neighbours

$n = 0
foreach ($step in $plan) {
    $n++
    $s = $step.Scenario
    $i = $step.Iteration
    $variant = $s.Variants[($i - 1) % $s.Variants.Count]
    $text = $variant.Replace('__N__', [string]$i).Replace('__TMP__', $WorkDir)
    $file = Join-Path $ScenarioDir ("{0}_{1:D3}.ps1" -f $s.Id, $i)
    Set-Content -Path $file -Value $text -Encoding UTF8

    $policy = if ($s.ContainsKey('Launcher') -and $s.Launcher -eq 'Bypass') { 'Bypass' } else { 'RemoteSigned' }
    $start = Get-Date
    $proc = Start-Process -FilePath $psExe -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', $policy, '-File', "`"$file`"") `
        -WindowStyle Hidden -PassThru -Wait
    Start-Sleep -Seconds $SettleSeconds
    $end = Get-Date

    $Windows.Add([pscustomobject]@{
        ScenarioId = $s.Id; Iteration = $i; Start = $start; End = $end
        ScriptPath = $file; ScriptText = $text; ExitCode = $proc.ExitCode
    })
    Write-Host ("[{0}/{1}] {2} #{3} exit={4}" -f $n, $plan.Count, $s.Id, $i, $proc.ExitCode)
    Start-Sleep -Seconds 1   # gap between windows
}

# --------------------------------------------------------------------------
# Export
# --------------------------------------------------------------------------
function ConvertTo-OneLineXml([System.Diagnostics.Eventing.Reader.EventRecord]$Event) {
    # ToXml() escapes & and <; newlines inside text become character references
    # so each event stays on one line and parses back to the same text.
    return ($Event.ToXml() -replace "`r`n", '&#xD;&#xA;' -replace "`n", '&#xA;' -replace "`r", '&#xD;')
}

function Get-WindowEvents([string]$LogName, [int]$Id, [datetime]$Start, [datetime]$End) {
    try {
        return @(Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = $Id; StartTime = $Start; EndTime = $End } -ErrorAction Stop |
            Sort-Object RecordId)
    } catch [System.Exception] {
        if ($_.Exception.Message -match 'No events were found') { return @() }
        throw
    }
}

function Get-LongPath([string]$Path) {
    # Expand 8.3 short names (C:\Users\AZUREU~1) so equal paths compare equal.
    try { return (Get-Item -LiteralPath $Path -ErrorAction Stop).FullName } catch { return $Path }
}

function Test-SamePath([string]$A, [string]$B) {
    if (-not $A -or -not $B) { return $false }
    if ($A -ieq $B) { return $true }
    return ((Get-LongPath $A) -ieq (Get-LongPath $B))
}

function ConvertTo-YamlString([string]$Value) {
    return "'" + $Value.Replace("'", "''") + "'"
}

$Summary = New-Object System.Collections.Generic.List[object]
foreach ($group in ($Windows | Group-Object ScenarioId)) {
    $s = $Scenarios | Where-Object { $_.Id -eq $group.Name } | Select-Object -First 1
    $folder = Join-Path $OutDir ("lab__ps_{0}" -f $s.Id)
    New-Item -ItemType Directory -Force -Path $folder | Out-Null

    $psLines = New-Object System.Collections.Generic.List[string]
    $sysLines = New-Object System.Collections.Generic.List[string]
    $ownScriptEvents = 0
    foreach ($w in $group.Group) {
        foreach ($e in (Get-WindowEvents $PsLog 4104 $w.Start $w.End)) {
            $path = if ($e.Properties.Count -ge 5) { [string]$e.Properties[4].Value } else { '' }
            if ($path -and (Test-SamePath $path $RunnerPath)) { continue }   # never export this runner
            $blockText = if ($e.Properties.Count -ge 3) { [string]$e.Properties[2].Value } else { '' }
            if (($path -and (Test-SamePath $path $w.ScriptPath)) -or
                ($blockText.Trim() -eq ([string]$w.ScriptText).Trim())) { $ownScriptEvents++ }
            $psLines.Add((ConvertTo-OneLineXml $e))
        }
        if ($HaveSysmon -and $s.ContainsKey('Launcher')) {
            foreach ($e in (Get-WindowEvents $SysmonLog 1 $w.Start $w.End)) { $sysLines.Add((ConvertTo-OneLineXml $e)) }
        }
    }

    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllLines((Join-Path $folder 'events.xml'), $psLines, $utf8)
    $datasets = @(
        "  - name: powershell_4104",
        "    path: events.xml",
        "    sourcetype: XmlWinEventLog",
        "    source: XmlWinEventLog:Microsoft-Windows-PowerShell/Operational"
    )
    if ($sysLines.Count -gt 0) {
        [System.IO.File]::WriteAllLines((Join-Path $folder 'sysmon.xml'), $sysLines, $utf8)
        $datasets += @(
            "  - name: sysmon_process_creation",
            "    path: sysmon.xml",
            "    sourcetype: XmlWinEventLog",
            "    source: XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
        )
    }

    $windowsYaml = $group.Group | ForEach-Object {
        "  - { iteration: $($_.Iteration), start: '$($_.Start.ToUniversalTime().ToString('o'))', end: '$($_.End.ToUniversalTime().ToString('o'))', exit_code: $($_.ExitCode) }"
    }
    $manifest = @(
        "# Recorded on an isolated lab VM by lab_capture/Invoke-BenignPsScenarios.ps1.",
        "# Every event in the listed time windows is benign: the VM ran only this scenario",
        "# (plus normal background activity of a clean Windows install).",
        "label_basis: $(ConvertTo-YamlString ('recorded benign admin workflow: ' + $s.Context))",
        "synthetic: false",
        "capture_run_id: '$RunId'",
        "capture_host: $(ConvertTo-YamlString $env:COMPUTERNAME)",
        "target_detections:"
    ) + ($s.Rules | ForEach-Object { "  - $(ConvertTo-YamlString $_)" }) + @(
        "windows:"
    ) + $windowsYaml + @(
        "sourcetype: XmlWinEventLog",
        "source: XmlWinEventLog:Microsoft-Windows-PowerShell/Operational",
        "datasets:"
    ) + $datasets
    [System.IO.File]::WriteAllLines((Join-Path $folder 'manifest.yml'), [string[]]$manifest, $utf8)

    $Summary.Add([pscustomobject]@{
        Folder = Split-Path $folder -Leaf; Runs = $group.Count
        Events4104 = $psLines.Count; FromScenarioScript = $ownScriptEvents; Sysmon = $sysLines.Count
    })
}

# --------------------------------------------------------------------------
# Clean up and report
# --------------------------------------------------------------------------
Remove-Item -Recurse -Force -Path $ScenarioDir -ErrorAction SilentlyContinue
if (-not $WorkDirExisted) { Remove-Item -Recurse -Force -Path $WorkDir -ErrorAction SilentlyContinue }
if (-not (Get-ChildItem -Path $WorkRoot -Force -ErrorAction SilentlyContinue)) { Remove-Item -Force -Path $WorkRoot -ErrorAction SilentlyContinue }
if (-not $KeepLogging) {
    if ($null -eq $PrevSbl) { Remove-ItemProperty -Path $SblKey -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue }
    else { Set-ItemProperty -Path $SblKey -Name EnableScriptBlockLogging -Value $PrevSbl -Type DWord }
}

$Summary | Format-Table -AutoSize | Out-String | Write-Host
$missingOwn = @($Summary | Where-Object { $_.FromScenarioScript -eq 0 })
if ($missingOwn.Count -gt 0) {
    Write-Warning ("No 4104 event from the scenario script itself in: {0}. Check that Script Block Logging is on." -f (($missingOwn.Folder) -join ', '))
}

Write-Host @'
Not covered (their only trigger is harmful or an attack tool, so no benign scenario is generated):
  Delete ShadowCopy With PowerShell; Powershell Remove Windows Defender Directory;
  Powershell Enable SMB1Protocol Feature; Unloading AMSI via Reflection;
  Detect Mimikatz With PowerShell Script Block Logging; Mailsniper Invoke functions;
  ServicePrincipalNames Discovery with PowerShell; Disabled Kerberos Pre-Authentication Discovery With PowerView;
  Powershell Fileless Process Injection via GetProcAddress; Detect Empire with PowerShell Script Block Logging;
  Windows Enable PowerShell Web Access.
Manual (need a person at the desktop, Sysmon, and the Endpoint data model):
  Windows Explorer.exe Spawning PowerShell or Cmd; Windows Explorer LNK Exploit Process Launch With Padding.
  Open PowerShell or cmd from the Start menu or File Explorer during a separate, timed capture.
'@
Write-Host "Output: $OutDir"
Write-Host 'Next: copy the lab__ps_* folders to original/attacks/benign/, rebuild the set, then review the labels.'
