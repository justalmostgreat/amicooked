# No real scheduler calls. Command stand-ins capture intentions in memory only.
# Windows principal resolution is the one platform-specific expression substituted.
param([Parameter(Mandatory=$true)][string]$Source)
$ErrorActionPreference = 'Stop'
$tokens=$null
$errors=$null
$raw = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $Source))
[void][System.Management.Automation.Language.Parser]::ParseInput($raw,[ref]$tokens,[ref]$errors)
if ($errors.Count -gt 0) { throw "PowerShell source failed parsing" }
function Check([bool]$Value,[string]$Name) {
    if (-not $Value) { throw "FAILED $Name" }
    Write-Output "PASS $Name"
}
# Resolve native identifiers before any code runs. Each mock below is defined
# in this process, never imported from Task Scheduler.
$body = $raw.Replace('[System.Security.Principal.WindowsIdentity]::GetCurrent().Name',"'SAMPLE\Test'")
$body = $body.Replace('exit 1',"throw 'validation declined'").Replace('exit 0','return')
$run = [scriptblock]::Create($body)
$env:AIA_PROGRAM = 'C:\Users\A Test & Sam (1)\AppData\Local\AmIAffected\bin\amiaffected.exe'
$env:AIA_NAME = 'AmIAffected-Daily-test'
$script:task=$null
$script:events=@()
function Get-ScheduledTask {
    param($TaskName,$TaskPath)
    if ($TaskPath -ne '\') {throw 'Path changed'}
    if ($script:task -and (!$TaskName -or $script:task.TaskName -eq $TaskName)) { $script:task }
}
function New-ScheduledTaskAction {
    param($Execute,$Argument)
    [pscustomobject]@{Execute=$Execute;Arguments=$Argument}
}
function New-ScheduledTaskTrigger {
    param([switch]$Daily,[DateTime]$At)
    if (!$Daily -or $At.Hour -ne 9 -or $At.Minute -ne 0) {throw 'Bad trigger'}
    [pscustomobject]@{StartBoundary=$At;DaysInterval=1}
}
function New-ScheduledTaskPrincipal {
    param($UserId,$LogonType,$RunLevel)
    if ($RunLevel -ne 'Limited' -or $UserId -ne 'SAMPLE\Test' -or $LogonType -ne 'Interactive') { throw 'Bad principal' }
    [pscustomobject]@{UserId=$UserId;LogonType=$LogonType;RunLevel=$RunLevel}
}
function New-ScheduledTaskSettingsSet {
    param([switch]$StartWhenAvailable,[timespan]$ExecutionTimeLimit,[switch]$AllowStartIfOnBatteries,[switch]$DontStopIfGoingOnBatteries)
    if ($ExecutionTimeLimit.TotalMinutes -ne 5 -or !$StartWhenAvailable) {throw 'Bad settings'}
    [pscustomobject]@{Enabled=$true}
}
function Register-ScheduledTask {
    param($TaskName,$TaskPath,$Action,$Principal,$Trigger,$Settings)
    if ($script:task -or $TaskPath -ne '\') {throw 'Unexpected registration'}
    $script:events += 'installed'
    $script:task=[pscustomobject]@{TaskName=$TaskName;Actions=@($Action);Principal=$Principal;Triggers=@($Trigger);Settings=$Settings;State='Ready'}
}
function Unregister-ScheduledTask {
    param($TaskPath,$TaskName,[bool]$Confirm)
    if ($TaskName -ne $script:task.TaskName -or $TaskPath -ne '\' -or $Confirm) {throw 'Wrong task'}
    $script:events+='removed'
    $script:task=$null
}
function Reject([string]$Op,[string]$Title) {
    $env:AIA_OPERATION=$Op
    $rejected=$false
    try { & $run } catch { $rejected=$true }
    Check $rejected $Title
}
Check ($errors.Count -eq 0) 'parse task source'
Reject 'active' 'absent task is inactive'
$env:AIA_OPERATION='install'
& $run
Check ($script:task.Actions.Count -eq 1 -and $script:task.Actions[0].Execute -eq $env:AIA_PROGRAM -and $script:task.Actions[0].Arguments -eq 'daily run') 'fixed task and literal executable path'
Check ($script:task.Principal.RunLevel -eq 'Limited' -and $script:task.Triggers[0].StartBoundary.Hour -eq 9) '9 AM limited principal'
Reject 'install' 'never overwrite an existing task'
$env:AIA_OPERATION='active'; & $run
$script:task.State='Disabled'
Reject 'active' 'disabled task is inactive'
$script:task.State='Ready'
$script:task.Actions[0].Arguments='other'
Reject 'remove' 'do not remove a different task'
$script:task.Actions[0].Arguments='daily run'
$env:AIA_OPERATION='remove'; & $run; & $run
Check (!$script:task -and ($script:events -join ',') -eq 'installed,removed') 'remove only once'
