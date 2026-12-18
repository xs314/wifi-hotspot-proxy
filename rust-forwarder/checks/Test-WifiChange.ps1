$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot) 'WifiChange.ps1')
function Run-Scenario([bool]$On,[bool]$Capture,[string]$Fail=''){
 $script:trace=New-Object 'System.Collections.Generic.List[string]'
 $argsMap=@{
 Validate={ $script:trace.Add('validate');if($Fail -eq 'validation'){throw 'invalid input'} }
 ReadState={ [pscustomobject]@{HotspotOn=$On;Capture=$(if($Capture){[pscustomobject]@{AllClients=$true}}else{$null})} }
 PauseCapture={ $script:trace.Add('pause') }
 TurnOff={ $script:trace.Add('off') }
 Configure={ $script:trace.Add('configure');if($Fail -eq 'configure'){throw 'configure failed'} }
 TurnOn={ $script:trace.Add('on') }
 ResumeCapture={ $script:trace.Add('resume');if($Fail -eq 'resume'){throw 'resume denied'} }
 }
 $failed=$false;try{$null=Invoke-WifiChange @argsMap}catch{$failed=$true}
 [pscustomobject]@{Trace=($script:trace -join ',');Failed=$failed}
}
$active=Run-Scenario $true $true
if($active.Failed -or $active.Trace -ne 'validate,pause,off,configure,on,resume'){throw 'Active capture sequencing failed'}
$disabled=Run-Scenario $false $false
if($disabled.Failed -or $disabled.Trace -ne 'validate,configure'){throw 'Originally off hotspot was incorrectly enabled'}
$invalid=Run-Scenario $true $true 'validation'
if(-not $invalid.Failed -or $invalid.Trace -ne 'validate'){throw 'Invalid input interrupted networking'}
$failure=Run-Scenario $true $true 'configure'
if(-not $failure.Failed -or $failure.Trace -ne 'validate,pause,off,configure,on,resume'){throw 'Failed configure did not restore previous state'}
$resume=Run-Scenario $true $true 'resume'
if(-not $resume.Failed -or $resume.Trace -ne 'validate,pause,off,configure,on,resume'){throw 'Resume failure triggered duplicate restart'}
[pscustomobject]@{ScenariosPassed=5;RealNetworkChanged=$false;ActiveTrace=$active.Trace;FailureRecovery=$failure.Trace}|ConvertTo-Json
