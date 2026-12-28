$ErrorActionPreference = 'Stop'
$name = $env:AIA_NAME
$exe = $env:AIA_PROGRAM
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$existing = @(Get-ScheduledTask -TaskPath '\' | Where-Object { $_.TaskName -eq $name })
if ($env:AIA_OPERATION -eq 'install') {
    if ($existing.Count -ne 0) { throw 'Conflicting task' }
    $action = New-ScheduledTaskAction -Execute $exe -Argument 'daily run'
    $time = New-ScheduledTaskTrigger -Daily -At ([DateTime]::Today.AddHours(9))
    $who = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $name -TaskPath '\' -Action $action -Principal $who -Trigger $time -Settings $settings | Out-Null
    $existing = @(Get-ScheduledTask -TaskName $name -TaskPath '\')
}
if ($existing.Count -eq 0 -and $env:AIA_OPERATION -eq 'remove') { exit 0 }
if ($existing.Count -ne 1) { exit 1 }
$task = $existing[0]
if ($task.Actions.Count -ne 1 -or $task.Actions[0].Execute -ne $exe -or $task.Actions[0].Arguments -ne 'daily run') { exit 1 }
if ($env:AIA_OPERATION -eq 'remove') {
    Unregister-ScheduledTask -TaskPath '\' -TaskName $name -Confirm:$false
} elseif ($task.State -eq 'Disabled') { exit 1 }
